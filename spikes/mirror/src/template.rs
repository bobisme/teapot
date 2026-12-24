//! From a browser's hello to new hellos of the same shape.

use std::collections::BTreeSet;
use std::sync::Arc;

use rustls::client::{ClientHelloShape, KeyShareSelection, KeyShareSelector};
use rustls::crypto::aws_lc_rs::kx_group;
use rustls::crypto::{ActiveKeyExchange, CryptoProvider, SecureRandom, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{ClientConfig, NamedGroup};

use crate::extra::{DECOMPRESSORS, SECP521R1};
use crate::hello::{Hello, is_grease, names, numbers};

const SERVER_NAME: u16 = 0;
const GROUPS: u16 = 10;
const SIGNATURE_ALGORITHMS: u16 = 13;
const ALPN: u16 = 16;
const PADDING: u16 = 21;
const COMPRESS_CERTIFICATE: u16 = 27;
const RECORD_SIZE_LIMIT: u16 = 28;
const DELEGATED_CREDENTIAL: u16 = 34;
const SESSION_TICKET: u16 = 35;
const PRE_SHARED_KEY: u16 = 41;
const EARLY_DATA: u16 = 42;
const VERSIONS: u16 = 43;
const COOKIE: u16 = 44;
const KEY_SHARE: u16 = 51;
const ALPS: u16 = 17613;
const ECH: u16 = 65037;

/// Extensions whose body is the same in every hello of one browser, checked in
/// notes/browser-hellos. Any other body is copied only while it does not change.
const CONSTANT: [u16; 13] = [
    5,
    11,
    18,
    23,
    27,
    RECORD_SIZE_LIMIT,
    DELEGATED_CREDENTIAL,
    45,
    17513,
    17613,
    51764,
    65281,
    PADDING,
];

/// How the browser arranges its extensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Order {
    /// The same in every hello.
    Fixed,
    /// Drawn for every hello, between two GREASE extensions (Chromium).
    Shuffled,
}

/// What a server can tell a browser by.
#[derive(Debug, Clone)]
pub struct Template {
    suites: Vec<u16>,
    /// Without the browser's own secrets: see [`Template::learn`].
    extensions: Vec<(u16, Vec<u8>)>,
    order: Order,
    alpn: Vec<Vec<u8>>,
    /// Groups with a key share, in order, without GREASE.
    shared: Vec<u16>,
    grease_share: bool,
    /// The X25519 share is the one inside the X25519MLKEM768 share (Firefox).
    one_x25519: bool,
    ech: Option<Ech>,
    /// Extensions of unknown meaning left out because their body changes.
    pub left_out: Vec<u16>,
}

/// The visible parts of an outer ECH extension.
#[derive(Debug, Clone)]
struct Ech {
    kdf: u16,
    aeads: Vec<u16>,
    /// `enc` is a real X25519 key: its top bit is never set.
    real_key: bool,
    payloads: Vec<usize>,
}

impl Ech {
    fn learn(body: &[u8], order: Order, firefox: bool) -> Result<Self, String> {
        if body.len() < 10 || body[0] != 0 {
            return Err("not an outer ECH extension".into());
        }
        let ids = numbers(&body[1..5]);
        let enc = usize::from(numbers(&body[6..8])[0]);
        let size = body
            .len()
            .checked_sub(10 + enc)
            .ok_or("ECH extension is cut")?;
        if enc != 32 {
            return Err(format!("ECH with a key of {enc} bytes"));
        }
        Ok(match (order, firefox) {
            // BoringSSL draws 4 to 7 blocks of 32 bytes; the tag is 16 more.
            (Order::Shuffled, _) => Self {
                kdf: ids[0],
                aeads: vec![ids[1]],
                real_key: true,
                payloads: (4..=7).map(|blocks| 32 * blocks + 16).collect(),
            },
            (Order::Fixed, true) => Self {
                kdf: ids[0],
                aeads: vec![1, 3],
                real_key: false,
                payloads: vec![size],
            },
            (Order::Fixed, false) => Self {
                kdf: ids[0],
                aeads: vec![ids[1]],
                real_key: true,
                payloads: vec![size],
            },
        })
    }

    fn draw(&self, random: &dyn SecureRandom) -> Result<Vec<u8>, String> {
        let mut enc = [0; 32];
        if self.real_key {
            let key = kx_group::X25519.start().map_err(|e| e.to_string())?;
            enc.copy_from_slice(key.pub_key());
        } else {
            fill(random, &mut enc)?;
        }
        let mut payload = vec![0; self.payloads[below(random, self.payloads.len())?]];
        fill(random, &mut payload)?;
        let mut id = [0];
        fill(random, &mut id)?;

        let mut out = vec![0];
        out.extend(self.kdf.to_be_bytes());
        out.extend(self.aeads[below(random, self.aeads.len())?].to_be_bytes());
        out.extend(id);
        out.extend(32_u16.to_be_bytes());
        out.extend(enc);
        out.extend(length(&payload)?);
        out.extend(payload);
        Ok(out)
    }
}

fn length(data: &[u8]) -> Result<[u8; 2], String> {
    u16::try_from(data.len())
        .map(u16::to_be_bytes)
        .map_err(|e| e.to_string())
}

fn fill(random: &dyn SecureRandom, out: &mut [u8]) -> Result<(), String> {
    random.fill(out).map_err(|_| "no random bytes".to_owned())
}

/// A number below `limit`, which is small: the bias of the remainder is under
/// 2^-24.
fn below(random: &dyn SecureRandom, limit: usize) -> Result<usize, String> {
    let mut bytes = [0; 4];
    fill(random, &mut bytes)?;
    Ok(u32::from_be_bytes(bytes) as usize % limit)
}

fn grease(random: &dyn SecureRandom) -> Result<u16, String> {
    Ok(u16::try_from(below(random, 16)?).unwrap_or_default() * 0x1010 + 0x0a0a)
}

/// `body` with every GREASE number after `skip` bytes replaced by `value`.
fn regrease(body: &[u8], skip: usize, value: u16) -> Vec<u8> {
    let mut out = body.to_vec();
    for two in out[skip..].chunks_exact_mut(2) {
        if is_grease(u16::from_be_bytes([two[0], two[1]])) {
            two.copy_from_slice(&value.to_be_bytes());
        }
    }
    out
}

impl Template {
    /// Learns from hellos of one browser and one kind of connection; the first
    /// is enough, more of them confirm what stays.
    pub fn learn(hellos: &[Hello]) -> Result<Self, String> {
        let [first, rest @ ..] = hellos else {
            return Err("no hello".into());
        };
        let leads = first.extensions.first().is_some_and(|(k, _)| is_grease(*k));
        let kinds = |hello: &Hello| -> Vec<u16> {
            let kinds = hello.extensions.iter().map(|(kind, _)| *kind);
            kinds.filter(|kind| !is_grease(*kind)).collect()
        };
        // Safari leads with GREASE too but has a fixed order and no ECH.
        let order = if rest.iter().any(|hello| kinds(hello) != kinds(first))
            || rest.is_empty() && leads && first.body(ECH).is_some()
        {
            Order::Shuffled
        } else {
            Order::Fixed
        };
        let firefox =
            first.body(DELEGATED_CREDENTIAL).is_some() && first.body(RECORD_SIZE_LIMIT).is_some();

        let mut left_out = Vec::new();
        let mut extensions = Vec::new();
        for (kind, body) in &first.extensions {
            let (kind, body) = (*kind, body.clone());
            let changes = || {
                rest.iter()
                    .any(|hello| hello.body(kind) != Some(body.as_slice()))
            };
            match kind {
                // Never the browser's own: this side has other tickets, keys
                // and cookies, or none.
                PRE_SHARED_KEY | EARLY_DATA | COOKIE => {}
                SERVER_NAME | ALPN | KEY_SHARE | SESSION_TICKET => {
                    extensions.push((kind, Vec::new()));
                }
                ECH => extensions.push((kind, Vec::new())),
                GROUPS | SIGNATURE_ALGORITHMS | VERSIONS => extensions.push((kind, body)),
                _ if is_grease(kind) || CONSTANT.contains(&kind) => extensions.push((kind, body)),
                _ if changes() => left_out.push(kind),
                _ => extensions.push((kind, body)),
            }
        }
        // Places for what only a second hello or a resumed session has, where
        // NSS writes them; Chromium's are drawn with the rest.
        for (kind, after) in [(COOKIE, SIGNATURE_ALGORITHMS), (EARLY_DATA, KEY_SHARE)] {
            let at = extensions.iter().position(|(kind, _)| *kind == after);
            extensions.insert(at.map_or(0, |at| at + 1), (kind, Vec::new()));
        }

        let shares = first.shares()?;
        let hybrid = share(&shares, NamedGroup::X25519MLKEM768);
        let single = share(&shares, NamedGroup::X25519);
        Ok(Self {
            suites: first.suites.clone(),
            order,
            alpn: first.alpn()?,
            grease_share: shares.iter().any(|(group, _)| is_grease(*group)),
            one_x25519: matches!((hybrid, single), (Some(h), Some(s)) if h.ends_with(s)),
            shared: shares
                .iter()
                .map(|(group, _)| *group)
                .filter(|group| !is_grease(*group))
                .collect(),
            ech: first
                .body(ECH)
                .map(|body| Ech::learn(body, order, firefox))
                .transpose()?,
            extensions,
            left_out,
        })
    }

    fn body(&self, kind: u16) -> Option<&[u8]> {
        let found = self.extensions.iter().find(|(found, _)| *found == kind);
        found.map(|(_, body)| body.as_slice())
    }

    pub const fn order(&self) -> Order {
        self.order
    }

    /// `base` with the browser's groups in the browser's order, and only what
    /// the browser offers.
    ///
    /// # Errors
    ///
    /// A key share for a group `base` does not have.
    pub fn provider(&self, base: &CryptoProvider) -> Result<CryptoProvider, String> {
        let offered = self
            .extensions
            .iter()
            .find(|(kind, _)| *kind == GROUPS)
            .map(|(_, body)| numbers(&body[2..]))
            .unwrap_or_default();
        let mut provider = base.clone();
        provider.kx_groups.clear();
        let find = |wanted: u16| {
            base.kx_groups
                .iter()
                .chain([&SECP521R1])
                .find(|group| u16::from(group.name()) == wanted)
        };
        for group in &self.shared {
            let found = find(*group).ok_or(format!("no key exchange for group {group:04x}"))?;
            provider.kx_groups.push(
                if found.name() == NamedGroup::X25519MLKEM768 && !self.one_x25519 {
                    &SEPARATE
                } else {
                    *found
                },
            );
        }
        for group in offered.iter().filter(|group| !self.shared.contains(group)) {
            provider.kx_groups.extend(find(*group));
        }
        provider
            .cipher_suites
            .retain(|suite| self.suites.contains(&u16::from(suite.suite())));
        Ok(provider)
    }

    /// Groups and cipher suites the browser offers and `provider` cannot do.
    pub fn unsupported(&self, provider: &CryptoProvider) -> (Vec<u16>, Vec<u16>) {
        let groups: BTreeSet<u16> = provider.kx_groups.iter().map(|g| g.name().into()).collect();
        let suites: BTreeSet<u16> = provider
            .cipher_suites
            .iter()
            .map(|s| s.suite().into())
            .collect();
        let offered = self.extensions.iter().find(|(kind, _)| *kind == GROUPS);
        let missing = |all: Vec<u16>, have: &BTreeSet<u16>| {
            all.into_iter()
                .filter(|value| !is_grease(*value) && !have.contains(value))
                .collect()
        };
        (
            missing(
                offered
                    .map(|(_, body)| numbers(&body[2..]))
                    .unwrap_or_default(),
                &groups,
            ),
            missing(self.suites.clone(), &suites),
        )
    }

    /// Makes `config`, which is for one connection and has
    /// [`Template::provider`], send a new hello of this shape.
    pub fn configure(&self, config: &mut ClientConfig) -> Result<(), String> {
        let shape = self.draw(config.crypto_provider().secure_random)?;
        config.alpn_protocols.clone_from(&self.alpn);
        let compressions = self.body(COMPRESS_CERTIFICATE).map_or(&[][..], |b| &b[1..]);
        config.cert_decompressors = DECOMPRESSORS
            .into_iter()
            .filter(|one| numbers(compressions).contains(&one.algorithm().into()))
            .collect();
        config.kx_selector = FIRST.get(self.shared.len()).ok_or("too many key shares")?;
        config.client_hello_shape = Some(Arc::new(shape));
        Ok(())
    }

    fn draw(&self, random: &dyn SecureRandom) -> Result<ClientHelloShape, String> {
        let suite = grease(random)?;
        let group = grease(random)?;
        let algorithm = grease(random)?;
        let version = grease(random)?;
        // As BoringSSL: the two GREASE extensions never have the same number.
        let lead = grease(random)?;
        let trail = match grease(random)? {
            same if same == lead => same ^ 0x1010,
            other => other,
        };

        let mut greased = 0;
        let mut extensions = Vec::with_capacity(self.extensions.len());
        for (kind, body) in &self.extensions {
            extensions.push(match *kind {
                kind if is_grease(kind) => {
                    greased += 1;
                    (if greased == 1 { lead } else { trail }, Some(body.clone()))
                }
                SERVER_NAME | ALPN | KEY_SHARE | COOKIE | EARLY_DATA => (*kind, None),
                GROUPS => (*kind, Some(regrease(body, 2, group))),
                SIGNATURE_ALGORITHMS => (*kind, Some(regrease(body, 2, algorithm))),
                VERSIONS => (*kind, Some(regrease(body, 1, version))),
                ECH => {
                    let ech = self.ech.as_ref().ok_or("no ECH to draw")?;
                    (ECH, Some(ech.draw(random)?))
                }
                kind => (kind, Some(body.clone())),
            });
        }
        if self.order == Order::Shuffled {
            let moves: Vec<usize> = (0..extensions.len())
                .filter(|at| !is_grease(extensions[*at].0) && extensions[*at].0 != PADDING)
                .collect();
            for last in (1..moves.len()).rev() {
                extensions.swap(moves[last], moves[below(random, last + 1)?]);
            }
        }
        extensions.push((PRE_SHARED_KEY, None));

        Ok(ClientHelloShape {
            cipher_suites: self
                .suites
                .iter()
                .map(|value| if is_grease(*value) { suite } else { *value })
                .collect(),
            extensions,
            grease_key_share: self.grease_share.then_some(group),
            // Chrome 160's are empty (h2_capture.py).
            application_settings: self
                .body(ALPS)
                .map(names)
                .transpose()?
                .unwrap_or_default()
                .into_iter()
                .map(|protocol| (protocol, Vec::new()))
                .collect(),
        })
    }
}

fn share(shares: &[(u16, Vec<u8>)], group: NamedGroup) -> Option<&[u8]> {
    shares
        .iter()
        .find(|(found, _)| *found == u16::from(group))
        .map(|(_, key)| key.as_slice())
}

/// Sends key shares for the first groups of the provider.
#[derive(Debug)]
struct First(usize);

static FIRST: [First; 6] = [First(0), First(1), First(2), First(3), First(4), First(5)];

impl KeyShareSelector for First {
    fn select_key_shares(
        &self,
        _hint: Option<usize>,
        _supported: &[&'static dyn SupportedKxGroup],
    ) -> KeyShareSelection {
        (0..self.0).fold(KeyShareSelection::new(), KeyShareSelection::with)
    }
}

/// X25519MLKEM768 that does not lend its X25519 key to the X25519 share:
/// Chromium makes one key for each.
#[derive(Debug)]
struct Separate;

static SEPARATE: Separate = Separate;

impl SupportedKxGroup for Separate {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        Ok(Box::new(SeparateKey(kx_group::X25519MLKEM768.start()?)))
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        kx_group::X25519MLKEM768.name()
    }

    fn fips(&self) -> bool {
        kx_group::X25519MLKEM768.fips()
    }

    fn usable_for_version(&self, version: rustls::ProtocolVersion) -> bool {
        kx_group::X25519MLKEM768.usable_for_version(version)
    }
}

struct SeparateKey(Box<dyn ActiveKeyExchange>);

impl ActiveKeyExchange for SeparateKey {
    fn complete(
        self: Box<Self>,
        peer: &[u8],
    ) -> Result<rustls::crypto::SharedSecret, rustls::Error> {
        self.0.complete(peer)
    }

    fn pub_key(&self) -> &[u8] {
        self.0.pub_key()
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        self.0.group()
    }
}
