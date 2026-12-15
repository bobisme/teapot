//! The NS delegation check (bn-bze7, notes/oob-layout.md section 8).
//!
//! With `--dns`, the server asks the system resolver for the NS records of
//! `--domain` and compares them with `--ns`; it also asks whether each
//! `--ns` name resolves to a `--public-ip` address. These lookups are the
//! only DNS traffic the server sends: the DNS listener itself never asks
//! anyone anything.
//!
//! The check runs once when `serve` starts (after its listeners run, since
//! a working delegation sends the resolver back to this server) and again on
//! a `/v1/health` request when the last result is older than
//! [`CHECK_INTERVAL`]; one check at a time.
//!
//! A check has one absolute deadline, [`CHECK_BUDGET`] from its start (the
//! server's `DnsLimits::delegation_budget`). Every I/O step of every lookup
//! (the UDP receive, the TCP connect, each partial write, the length read
//! and each partial body read) waits at most the time left until it, and
//! the lookup stops when it passes: a resolver that answers one byte at a
//! time cannot hold a check, or `serve` starting, past the budget. A TCP
//! answer longer than [`MAX_TCP_ANSWER`] is refused before it is read.
//!
//! The resolver is a [`Resolve`], so tests inject one. [`SystemResolver`]
//! is the one `serve` uses: the `nameserver` lines of `/etc/resolv.conf`
//! (at most three, as the C library takes them), asked over UDP with a
//! random id from a connected socket, and again over TCP when the answer is
//! truncated, as the DNS protocol says. A file with no `nameserver` is an
//! error, not a guess.

use std::fmt::Write as _;
use std::io::{self, Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use time::OffsetDateTime;

use crate::dns::{self, Name, Record, Response, rcode, rtype};
use crate::wire;

/// How long a result is used before a health request checks again.
pub const CHECK_INTERVAL: Duration = Duration::from_secs(60);

/// The most one check takes, every lookup included (module docs).
pub const CHECK_BUDGET: Duration = Duration::from_secs(5);

/// The longest TCP answer read: 8 KiB.
///
/// That is sixteen times the 512 bytes of a UDP answer. An NS answer with
/// its authority and glue records, or the A or AAAA set of one name, is far
/// shorter (an A record takes 16 bytes, so 8 KiB holds about 500
/// addresses); a longer declared length is refused before its body is
/// read.
pub const MAX_TCP_ANSWER: usize = 8192;

/// The most one query to one name server waits.
pub const QUERY_TIMEOUT: Duration = Duration::from_secs(2);

/// The system resolver's configuration.
pub const RESOLV_CONF: &str = "/etc/resolv.conf";

/// Name servers taken from it, as the C library does.
const MAX_SERVERS: usize = 3;

/// What a lookup found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup<T> {
    /// An answer (possibly empty).
    Found(T),
    /// The name does not exist (`NXDOMAIN`).
    NoName,
    /// No answer: why.
    Failed(String),
}

/// A resolver: [`SystemResolver`], or a test's.
pub trait Resolve: Send + Sync {
    /// The NS records of `domain`.
    fn ns(&self, domain: &Name, deadline: Instant) -> Lookup<Vec<Name>>;
    /// The A and AAAA records of `name`.
    fn addrs(&self, name: &Name, deadline: Instant) -> Lookup<Vec<IpAddr>>;
}

/// The system's resolver (module docs).
#[derive(Debug, Clone)]
pub struct SystemResolver {
    servers: Result<Vec<SocketAddr>, String>,
    timeout: Duration,
}

impl SystemResolver {
    /// The name servers of [`RESOLV_CONF`].
    #[must_use]
    pub fn system() -> Self {
        let servers = match std::fs::read_to_string(RESOLV_CONF) {
            Ok(text) => {
                let servers = parse_resolv_conf(&text);
                if servers.is_empty() {
                    Err(format!("{RESOLV_CONF} names no nameserver"))
                } else {
                    Ok(servers)
                }
            }
            Err(e) => Err(format!("cannot read {RESOLV_CONF}: {e}")),
        };
        Self {
            servers,
            timeout: QUERY_TIMEOUT,
        }
    }

    /// These name servers, each query waiting at most `timeout`.
    #[must_use]
    pub const fn with_servers(servers: Vec<SocketAddr>, timeout: Duration) -> Self {
        Self {
            servers: Ok(servers),
            timeout,
        }
    }

    fn lookup(&self, name: &Name, qtype: u16, deadline: Instant) -> Lookup<Vec<Record>> {
        let servers = match &self.servers {
            Ok(servers) => servers,
            Err(why) => return Lookup::Failed(why.clone()),
        };
        let mut why = Vec::new();
        for &server in servers {
            match self.ask(server, name, qtype, deadline) {
                Ok(r) if r.rcode == rcode::NOERROR => return Lookup::Found(r.records),
                Ok(r) if r.rcode == rcode::NXDOMAIN => return Lookup::NoName,
                Ok(r) => why.push(format!("{server} answered {}", rcode_name(r.rcode))),
                Err(e) => why.push(format!("{server}: {e}")),
            }
        }
        if why.is_empty() {
            why.push("no name server to ask".to_owned());
        }
        Lookup::Failed(why.join("; "))
    }

    fn ask(
        &self,
        server: SocketAddr,
        name: &Name,
        qtype: u16,
        deadline: Instant,
    ) -> Result<Response, String> {
        let until = deadline.min(Instant::now() + self.timeout);
        let mut id = [0_u8; 2];
        getrandom::fill(&mut id).map_err(|e| e.to_string())?;
        let id = u16::from_be_bytes(id);
        let query = dns::build_query(id, name, qtype);
        let local: SocketAddr = if server.is_ipv4() {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv6Addr::UNSPECIFIED, 0).into()
        };
        let socket = UdpSocket::bind(local).map_err(|e| e.to_string())?;
        // Connected: only the server's datagrams are read.
        socket.connect(server).map_err(|e| e.to_string())?;
        socket.send(&query).map_err(|e| e.to_string())?;
        let mut buf = vec![0_u8; 65_535];
        loop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err("no answer in time".to_owned());
            }
            socket
                .set_read_timeout(Some(left))
                .map_err(|e| e.to_string())?;
            let n = match socket.recv(&mut buf) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if timed_out(&e) => return Err("no answer in time".to_owned()),
                Err(e) => return Err(e.to_string()),
            };
            // Another id or question is not this answer: wait on. `TC` is
            // read from the checked header and question, before any answer
            // record, so a truncated answer cut inside its records still
            // goes to TCP (review th-1e96xo).
            let Ok(response) = dns::parse_response(&buf[..n], id, name, qtype) else {
                continue;
            };
            if response.truncated {
                return ask_tcp(server, &query, id, name, qtype, until);
            }
            return Ok(response);
        }
    }
}

/// The time left until `until`, or an error naming the step that ran out.
fn left(until: Instant, what: &str) -> Result<Duration, String> {
    let left = until.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(format!("no {what} in time over TCP"))
    } else {
        Ok(left)
    }
}

fn timed_out(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

/// All of `buf`, each partial write waiting at most the time left until
/// `until`.
fn write_all_by(stream: &mut TcpStream, mut buf: &[u8], until: Instant) -> Result<(), String> {
    while !buf.is_empty() {
        stream
            .set_write_timeout(Some(left(until, "write")?))
            .map_err(|e| e.to_string())?;
        match stream.write(buf) {
            Ok(0) => return Err("the connection closed during the write".to_owned()),
            Ok(n) => buf = &buf[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if timed_out(&e) => return Err("no write in time over TCP".to_owned()),
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(())
}

/// Exactly `buf.len()` bytes, each partial read waiting at most the time
/// left until `until`: a deadline, not a timeout per read.
fn read_exact_by(
    stream: &mut TcpStream,
    buf: &mut [u8],
    until: Instant,
    what: &str,
) -> Result<(), String> {
    let mut at = 0;
    while at < buf.len() {
        stream
            .set_read_timeout(Some(left(until, what)?))
            .map_err(|e| e.to_string())?;
        match stream.read(&mut buf[at..]) {
            Ok(0) => return Err(format!("the connection closed before the {what}")),
            Ok(n) => at += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if timed_out(&e) => return Err(format!("no {what} in time over TCP")),
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(())
}

/// The same query over TCP, as the protocol says for a truncated answer;
/// every step ends by `until` (module docs).
fn ask_tcp(
    server: SocketAddr,
    query: &[u8],
    id: u16,
    name: &Name,
    qtype: u16,
    until: Instant,
) -> Result<Response, String> {
    let mut stream = TcpStream::connect_timeout(&server, left(until, "connection")?)
        .map_err(|e| e.to_string())?;
    let mut framed = u16::try_from(query.len())
        .unwrap_or(0)
        .to_be_bytes()
        .to_vec();
    framed.extend_from_slice(query);
    write_all_by(&mut stream, &framed, until)?;
    let mut len = [0_u8; 2];
    read_exact_by(&mut stream, &mut len, until, "answer length")?;
    let len = usize::from(u16::from_be_bytes(len));
    if len > MAX_TCP_ANSWER {
        return Err(format!(
            "the TCP answer would be {len} bytes, more than {MAX_TCP_ANSWER}"
        ));
    }
    let mut msg = vec![0_u8; len];
    read_exact_by(&mut stream, &mut msg, until, "answer")?;
    let response = dns::parse_response(&msg, id, name, qtype).map_err(|e| e.to_string())?;
    // A truncated answer has no records read; over TCP there is nowhere
    // else to ask, so it is no answer rather than an empty one.
    if response.truncated {
        return Err("the TCP answer is truncated too".to_owned());
    }
    Ok(response)
}

impl Resolve for SystemResolver {
    fn ns(&self, domain: &Name, deadline: Instant) -> Lookup<Vec<Name>> {
        match self.lookup(domain, rtype::NS, deadline) {
            Lookup::Found(records) => Lookup::Found(
                records
                    .into_iter()
                    .filter_map(|r| match r {
                        Record::Ns(n) => Some(n),
                        Record::Addr(_) => None,
                    })
                    .collect(),
            ),
            Lookup::NoName => Lookup::NoName,
            Lookup::Failed(why) => Lookup::Failed(why),
        }
    }

    fn addrs(&self, name: &Name, deadline: Instant) -> Lookup<Vec<IpAddr>> {
        let mut found = Vec::new();
        let mut failed = Vec::new();
        let mut no_name = false;
        for qtype in [rtype::A, rtype::AAAA] {
            match self.lookup(name, qtype, deadline) {
                Lookup::Found(records) => {
                    found.extend(records.into_iter().filter_map(|r| match r {
                        Record::Addr(a) => Some(a),
                        Record::Ns(_) => None,
                    }));
                }
                Lookup::NoName => no_name = true,
                Lookup::Failed(why) => failed.push(why),
            }
        }
        if !found.is_empty() || (failed.is_empty() && !no_name) {
            Lookup::Found(found)
        } else if no_name {
            Lookup::NoName
        } else {
            Lookup::Failed(failed.join("; "))
        }
    }
}

const fn rcode_name(code: u8) -> &'static str {
    match code {
        rcode::FORMERR => "FORMERR",
        2 => "SERVFAIL",
        rcode::NOTIMP => "NOTIMP",
        rcode::REFUSED => "REFUSED",
        _ => "an error",
    }
}

/// The `nameserver` addresses of a resolv.conf, at most three, port 53. A
/// scoped IPv6 address (`fe80::1%eth0`) is skipped: it names no interface
/// here.
#[must_use]
pub fn parse_resolv_conf(text: &str) -> Vec<SocketAddr> {
    text.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            (words.next() == Some("nameserver"))
                .then(|| words.next())
                .flatten()
                .and_then(|w| w.parse::<IpAddr>().ok())
        })
        .map(|ip| SocketAddr::new(ip, 53))
        .take(MAX_SERVERS)
        .collect()
}

fn list(names: &[Name]) -> String {
    names
        .iter()
        .map(Name::presentation)
        .collect::<Vec<_>>()
        .join(", ")
}

fn ips(ips: &[IpAddr]) -> String {
    ips.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// One check (module docs): what is wrong, and the fix. Every lookup ends
/// by one deadline, `budget` from now.
#[must_use]
pub fn check(
    domain: &Name,
    ns: &[Name],
    public: &[IpAddr],
    resolver: &dyn Resolve,
    now: OffsetDateTime,
    budget: Duration,
) -> wire::Delegation {
    let deadline = Instant::now() + budget;
    let d = domain.presentation();
    let want = list(ns);
    let glue = if ns.iter().any(|n| n.under(domain).is_some()) {
        format!(
            ", with glue A/AAAA records for the ones under {d} ({})",
            ips(public)
        )
    } else {
        String::new()
    };
    let set_ns =
        format!("at the registrar or parent zone of {d}, set its NS records to {want}{glue}");
    let (status, found, problem, fix) = match resolver.ns(domain, deadline) {
        Lookup::Failed(why) => (
            wire::UNRESOLVABLE,
            Vec::new(),
            Some(format!(
                "the system resolver could not look up the NS records of {d}: {why}"
            )),
            Some(format!(
                "check {RESOLV_CONF} and that this host reaches its name servers; then {set_ns}"
            )),
        ),
        Lookup::NoName => (
            wire::NOT_DELEGATED,
            Vec::new(),
            Some(format!("{d} does not exist in DNS")),
            Some(set_ns),
        ),
        Lookup::Found(found) => {
            let missing: Vec<Name> = ns
                .iter()
                .filter(|n| !found.iter().any(|f| f.same(n)))
                .cloned()
                .collect();
            let extra: Vec<Name> = found
                .iter()
                .filter(|f| !ns.iter().any(|n| n.same(f)))
                .cloned()
                .collect();
            let names: Vec<String> = found.iter().map(Name::presentation).collect();
            if found.is_empty() {
                (
                    wire::NOT_DELEGATED,
                    names,
                    Some(format!("{d} has no NS records")),
                    Some(set_ns),
                )
            } else if missing.is_empty() && extra.is_empty() {
                (wire::DELEGATED, names, None, None)
            } else {
                let mut why = format!("{d} is delegated to {}", list(&found));
                if !missing.is_empty() {
                    let _ = write!(why, "; missing --ns {}", list(&missing));
                }
                if !extra.is_empty() {
                    let _ = write!(why, "; not --ns: {}", list(&extra));
                }
                (wire::NOT_DELEGATED, names, Some(why), Some(set_ns))
            }
        }
    };
    let ns = ns
        .iter()
        .map(|n| ns_check(n, domain, public, resolver, deadline))
        .collect();
    wire::Delegation {
        status: status.to_owned(),
        checked_at: crate::store::rfc3339(now),
        found,
        problem,
        fix,
        ns,
    }
}

fn ns_check(
    name: &Name,
    domain: &Name,
    public: &[IpAddr],
    resolver: &dyn Resolve,
    deadline: Instant,
) -> wire::NsCheck {
    let n = name.presentation();
    let point = if name.under(domain).is_some() {
        format!(
            "give {n} glue A/AAAA records with {} at the parent zone of {}",
            ips(public),
            domain.presentation()
        )
    } else {
        format!("point the A/AAAA records of {n} at {}", ips(public))
    };
    let (addresses, ours, problem) = match resolver.addrs(name, deadline) {
        Lookup::Found(found) => {
            let ours = found
                .iter()
                .any(|a| public.iter().any(|p| p.to_canonical() == a.to_canonical()));
            let problem = if found.is_empty() {
                Some(format!("{n} has no A or AAAA records"))
            } else if ours {
                None
            } else {
                Some(format!(
                    "{n} resolves to {}, not to a --public-ip address",
                    ips(&found)
                ))
            };
            (found, ours, problem)
        }
        Lookup::NoName => (
            Vec::new(),
            false,
            Some(format!("{n} does not exist in DNS")),
        ),
        Lookup::Failed(why) => (
            Vec::new(),
            false,
            Some(format!("{n} could not be looked up: {why}")),
        ),
    };
    wire::NsCheck {
        name: n,
        addresses: addresses.iter().map(ToString::to_string).collect(),
        resolves_to_public_ip: ours,
        fix: problem.as_ref().map(|_| point),
        problem,
    }
}

/// The last result and the next check (module docs).
pub struct Delegations {
    resolver: Arc<dyn Resolve>,
    domain: Name,
    ns: Vec<Name>,
    public: Vec<IpAddr>,
    budget: Duration,
    last: Mutex<Option<(Instant, wire::Delegation)>>,
    running: Mutex<()>,
    checks: AtomicU64,
    reached: Arc<crate::limits::Reached>,
}

impl std::fmt::Debug for Delegations {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Delegations")
            .field("domain", &self.domain)
            .field("checks", &self.checks)
            .finish_non_exhaustive()
    }
}

impl Delegations {
    /// For `domain` served by `ns` at `public`, each check within `budget`;
    /// a check that uses all of it is counted in `reached`.
    #[must_use]
    pub fn new(
        resolver: Arc<dyn Resolve>,
        domain: Name,
        ns: Vec<Name>,
        public: Vec<IpAddr>,
        budget: Duration,
        reached: Arc<crate::limits::Reached>,
    ) -> Self {
        Self {
            resolver,
            domain,
            ns,
            public,
            budget,
            last: Mutex::new(None),
            running: Mutex::new(()),
            checks: AtomicU64::new(0),
            reached,
        }
    }

    /// Checks now, and keeps the result.
    pub fn refresh(&self) -> wire::Delegation {
        let _one = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        self.run()
    }

    fn run(&self) -> wire::Delegation {
        self.checks.fetch_add(1, Ordering::Relaxed);
        let started = Instant::now();
        let result = check(
            &self.domain,
            &self.ns,
            &self.public,
            &*self.resolver,
            OffsetDateTime::now_utc(),
            self.budget,
        );
        if started.elapsed() >= self.budget {
            self.reached.add(crate::limits::Bound::DnsDelegationBudget);
        }
        *self.last.lock().unwrap_or_else(PoisonError::into_inner) =
            Some((Instant::now(), result.clone()));
        result
    }

    /// The last result, checked again first when it is older than
    /// [`CHECK_INTERVAL`]. While another check runs, the last result.
    pub fn current(&self) -> Option<wire::Delegation> {
        let stale = |last: &Option<(Instant, wire::Delegation)>| {
            last.as_ref()
                .is_none_or(|(at, _)| at.elapsed() >= CHECK_INTERVAL)
        };
        let cached = || {
            self.last
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        };
        let last = cached();
        if !stale(&last) {
            return last.map(|(_, d)| d);
        }
        let Ok(_one) = self.running.try_lock() else {
            return last.map(|(_, d)| d);
        };
        // Another request may have checked while this one waited.
        let last = cached();
        if !stale(&last) {
            return last.map(|(_, d)| d);
        }
        Some(self.run())
    }

    /// Checks run since the server started.
    #[must_use]
    pub fn checks(&self) -> u64 {
        self.checks.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed {
        ns: Lookup<Vec<Name>>,
        addrs: Lookup<Vec<IpAddr>>,
    }

    impl Resolve for Fixed {
        fn ns(&self, _: &Name, _: Instant) -> Lookup<Vec<Name>> {
            self.ns.clone()
        }
        fn addrs(&self, _: &Name, _: Instant) -> Lookup<Vec<IpAddr>> {
            self.addrs.clone()
        }
    }

    fn name(s: &str) -> Name {
        Name::host(s).expect("name")
    }

    fn run(ns: Lookup<Vec<Name>>, addrs: Lookup<Vec<IpAddr>>) -> wire::Delegation {
        check(
            &name("oob.example.net"),
            &[name("ns1.oob.example.net"), name("NS2.other.test")],
            &["192.0.2.7".parse().expect("ip")],
            &Fixed { ns, addrs },
            OffsetDateTime::UNIX_EPOCH,
            CHECK_BUDGET,
        )
    }

    #[test]
    fn delegated_when_the_sets_match_in_any_case_and_order() {
        let d = run(
            Lookup::Found(vec![name("ns2.OTHER.test"), name("ns1.oob.example.net")]),
            Lookup::Found(vec!["192.0.2.7".parse().expect("ip")]),
        );
        assert_eq!(d.status, wire::DELEGATED);
        assert_eq!(d.problem, None);
        assert!(
            d.ns.iter()
                .all(|n| n.resolves_to_public_ip && n.problem.is_none())
        );
    }

    #[test]
    fn not_delegated_names_what_was_found_and_the_fix() {
        let d = run(
            Lookup::Found(vec![
                name("ns1.registrar.test"),
                name("ns1.oob.example.net"),
            ]),
            Lookup::Found(vec!["198.51.100.1".parse().expect("ip")]),
        );
        assert_eq!(d.status, wire::NOT_DELEGATED);
        assert_eq!(d.found, ["ns1.registrar.test", "ns1.oob.example.net"]);
        let problem = d.problem.expect("problem");
        assert!(problem.contains("missing --ns ns2.other.test"), "{problem}");
        assert!(
            problem.contains("not --ns: ns1.registrar.test"),
            "{problem}"
        );
        let fix = d.fix.expect("fix");
        assert!(
            fix.contains("set its NS records to ns1.oob.example.net, ns2.other.test"),
            "{fix}"
        );
        assert!(fix.contains("glue"), "{fix}");
        let ns = &d.ns[0];
        assert!(!ns.resolves_to_public_ip);
        assert_eq!(ns.addresses, ["198.51.100.1"]);
        assert!(
            ns.problem
                .as_deref()
                .is_some_and(|p| p.contains("not to a --public-ip"))
        );
        assert!(
            ns.fix
                .as_deref()
                .is_some_and(|f| f.contains("glue A/AAAA records with 192.0.2.7"))
        );
        let none = run(Lookup::NoName, Lookup::NoName);
        assert_eq!(none.status, wire::NOT_DELEGATED);
        assert_eq!(none.found, Vec::<String>::new());
        assert!(none.problem.is_some_and(|p| p.contains("does not exist")));
        assert!(none.ns.iter().all(|n| n.problem.is_some()));
    }

    #[test]
    fn unresolvable_says_why() {
        let d = run(
            Lookup::Failed("127.0.0.1:53: no answer in time".to_owned()),
            Lookup::Failed("x".to_owned()),
        );
        assert_eq!(d.status, wire::UNRESOLVABLE);
        assert!(d.problem.is_some_and(|p| p.contains("no answer in time")));
        assert!(d.fix.is_some_and(|f| f.contains(RESOLV_CONF)));
    }

    #[test]
    fn the_result_is_kept_for_a_minute() {
        struct Counting(AtomicU64);
        impl Resolve for Counting {
            fn ns(&self, _: &Name, _: Instant) -> Lookup<Vec<Name>> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Lookup::NoName
            }
            fn addrs(&self, _: &Name, _: Instant) -> Lookup<Vec<IpAddr>> {
                Lookup::NoName
            }
        }
        let resolver = Arc::new(Counting(AtomicU64::new(0)));
        let d = Delegations::new(
            Arc::clone(&resolver) as Arc<dyn Resolve>,
            name("oob.test"),
            vec![name("ns.oob.test")],
            vec!["192.0.2.1".parse().expect("ip")],
            CHECK_BUDGET,
            Arc::default(),
        );
        assert!(d.current().is_some());
        assert!(d.current().is_some());
        assert_eq!(resolver.0.load(Ordering::Relaxed), 1);
        d.refresh();
        assert_eq!(resolver.0.load(Ordering::Relaxed), 2);
        assert_eq!(d.checks(), 2);
    }

    #[test]
    fn resolv_conf() {
        let text = "# x\nsearch lan\nnameserver 127.0.0.53\nnameserver fe80::1%eth0\n\
                    nameserver ::1\nnameserver 1.1.1.1\nnameserver 8.8.8.8\n";
        assert_eq!(
            parse_resolv_conf(text),
            vec![
                "127.0.0.53:53".parse::<SocketAddr>().expect("a"),
                "[::1]:53".parse().expect("a"),
                "1.1.1.1:53".parse().expect("a"),
            ]
        );
        assert_eq!(parse_resolv_conf("search lan\n"), Vec::<SocketAddr>::new());
    }
}
