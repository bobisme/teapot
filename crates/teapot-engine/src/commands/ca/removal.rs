//! The removal steps that `ca install`, `ca regenerate` and `ca removal` print.
//!
//! Every command prints one result line per store, and the lines follow one
//! rule: `removed` or `not present` is printed only when the query command
//! itself exited successfully, its output was parsed, and the certificate's
//! full SHA-256 fingerprint is absent. A missing tool, a failing command,
//! empty or unparseable output, or an unreadable store prints `UNKNOWN` with
//! the step name. A match prints `STILL TRUSTED`. The rule is written once
//! per tool, in the shell helper functions below; the commands only map the
//! helpers' states (`PRESENT`, `ABSENT`, `UNKNOWN:why`) to a line.

use teapot_api::commands::ca::{RemovalGroup, RemovalTarget};

use teapot_core::shell::Literal;
use teapot_core::shell::literals::{NSSDB, PROFILE_DIR};

use super::{FIREFOX_PROFILE_GLOBS, LEGACY_NICKNAMES, Root};

/// `teapot_file_fp FILE`: `PRESENT:<colon SHA-256>` for a file that is exactly
/// one certificate, proved by a round trip. A PEM file must equal what
/// `openssl x509 -outform PEM` writes for it (CRLF and trailing whitespace at
/// the end of the file aside); a DER file must be byte-identical to what
/// `openssl x509 -outform DER` writes. Anything else, such as trailing text, a
/// second certificate or two markers on one line, is
/// `UNKNOWN:not-a-single-certificate` and nothing is acted on.
pub(super) const FILE_FN: &str = r#"teapot_file_fp() { for tp_t in openssl cmp tr; do command -v "$tp_t" >/dev/null 2>&1 || { echo "UNKNOWN:$tp_t not found"; return; }; done; [ -r "$1" ] || { echo 'UNKNOWN:cannot read the file'; return; }; if tp_pem="$(openssl x509 -inform PEM -in "$1" -outform PEM 2>/dev/null)" && [ -n "$tp_pem" ]; then tp_in="$(tr -d '\r' <"$1")"; tp_in="${tp_in%"${tp_in##*[![:space:]]}"}"; [ "$tp_in" = "$tp_pem" ] || { echo 'UNKNOWN:not-a-single-certificate'; return; }; tp_fmt=PEM; else openssl x509 -inform DER -in "$1" -outform DER 2>/dev/null | cmp -s - "$1" || { echo 'UNKNOWN:not-a-single-certificate'; return; }; tp_fmt=DER; fi; tp_fp="$(openssl x509 -inform "$tp_fmt" -in "$1" -noout -fingerprint -sha256 2>/dev/null)" || { echo 'UNKNOWN:not-a-single-certificate'; return; }; echo "PRESENT:${tp_fp#*=}"; }"#;

/// `teapot_nss_fp DB NICKNAME`: `PRESENT:<colon SHA-256>` of the certificate
/// stored under that nickname, `ABSENT` when certutil says there is none, else
/// `UNKNOWN:why` (no tool, certutil failed for another reason, the output was
/// not exactly one certificate: the export must equal what openssl writes
/// back for it).
const NSS_FN: &str = r#"teapot_nss_fp() { for tp_t in certutil openssl tr; do command -v "$tp_t" >/dev/null 2>&1 || { echo "UNKNOWN:$tp_t not found"; return; }; done; tp_out="$(LC_ALL=C certutil -d "sql:$1" -L -a -n "$2" 2>&1)"; tp_rc=$?; tp_out="$(printf '%s\n' "$tp_out" | tr -d '\r')"; if [ "$tp_rc" -ne 0 ]; then case "$tp_out" in *'Could not find cert'*) echo ABSENT;; *) echo "UNKNOWN:certutil exited $tp_rc";; esac; return; fi; tp_rt="$(printf '%s\n' "$tp_out" | openssl x509 -outform PEM 2>/dev/null)" && [ "$tp_rt" = "$tp_out" ] || { echo 'UNKNOWN:not-a-single-certificate'; return; }; tp_fp="$(printf '%s\n' "$tp_out" | openssl x509 -noout -fingerprint -sha256 2>/dev/null)" || { echo 'UNKNOWN:not-a-single-certificate'; return; }; tp_fp="${tp_fp#*=}"; if printf '%s' "$tp_fp" | grep -Eq '^([0-9A-F]{2}:){31}[0-9A-F]{2}$'; then echo "PRESENT:$tp_fp"; else echo 'UNKNOWN:unexpected fingerprint output'; fi; }"#;

/// `teapot_bundle FILE COLON-SHA256`: `PRESENT` when the bundle holds the
/// certificate, `ABSENT` when every certificate in a readable, non-empty bundle
/// was parsed and none matches, else `UNKNOWN:why`.
const BUNDLE_FN: &str = r#"teapot_bundle() { for tp_t in awk openssl mktemp grep rm rmdir; do command -v "$tp_t" >/dev/null 2>&1 || { echo "UNKNOWN:$tp_t not found"; return; }; done; [ -r "$1" ] && [ -s "$1" ] || { echo 'UNKNOWN:the bundle is unreadable or empty'; return; }; tp_d="$(mktemp -d)" || { echo 'UNKNOWN:mktemp failed'; return; }; if ! awk -v d="$tp_d" '/BEGIN CERTIFICATE/{n++; f=d "/" n ".pem"} f{print > f} /END CERTIFICATE/{close(f); f=""}' "$1"; then rm -f "$tp_d"/*; rmdir "$tp_d"; echo 'UNKNOWN:awk failed'; return; fi; tp_n=0; tp_ok=0; tp_hit=0; for tp_f in "$tp_d"/*.pem; do [ -e "$tp_f" ] || continue; tp_n=$((tp_n+1)); if tp_fp="$(openssl x509 -in "$tp_f" -noout -fingerprint -sha256 2>/dev/null)"; then tp_ok=$((tp_ok+1)); [ "${tp_fp#*=}" = "$2" ] && tp_hit=1; fi; done; rm -f "$tp_d"/*; rmdir "$tp_d"; if [ "$tp_hit" = 1 ]; then echo PRESENT; elif [ "$tp_n" -gt 0 ] && [ "$tp_n" = "$tp_ok" ]; then echo ABSENT; else echo 'UNKNOWN:could not parse every certificate in the bundle'; fi; }"#;

/// `teapot_mac_keychain KEYCHAIN SHA1`: `PRESENT`, `ABSENT` or `UNKNOWN:why`.
/// `security find-certificate -a` exits 44 (errSecItemNotFound) when the
/// keychain holds no certificate; that is the one non-zero status taken as
/// absent. Any other non-zero status, or output with no `SHA-1 hash:` line,
/// is unknown.
const MAC_KEYCHAIN_FN: &str = r#"teapot_mac_keychain() { command -v security >/dev/null 2>&1 || { echo 'UNKNOWN:security not found'; return; }; tp_out="$(security find-certificate -a -Z "$1" 2>&1)"; tp_rc=$?; [ "$tp_rc" -eq 44 ] && { echo ABSENT; return; }; [ "$tp_rc" -eq 0 ] || { echo "UNKNOWN:security exited $tp_rc"; return; }; printf '%s\n' "$tp_out" | grep -q '^SHA-1 hash: ' || { echo 'UNKNOWN:no SHA-1 hashes in the output'; return; }; if printf '%s\n' "$tp_out" | grep -q "^SHA-1 hash: $2\$"; then echo PRESENT; else echo ABSENT; fi; }"#;

/// `teapot_mac_trust [-d]`: whether the (user or admin) trust settings list a
/// root by the teapot name. `dump-trust-settings` prints names, not hashes, so
/// this is a name check. Exit status 0 with a recognised listing is a real
/// answer; a non-zero status counts as absent only with the text "No Trust
/// Settings were found", otherwise it is unknown.
pub(super) const MAC_TRUST_FN: &str = r#"teapot_mac_trust() { command -v security >/dev/null 2>&1 || { echo 'UNKNOWN:security not found'; return; }; tp_out="$(security dump-trust-settings $1 2>&1)"; tp_rc=$?; if [ "$tp_rc" -ne 0 ]; then case "$tp_out" in *'No Trust Settings were found'*) echo ABSENT;; *) echo "UNKNOWN:security exited $tp_rc";; esac; return; fi; if printf '%s\n' "$tp_out" | grep -q 'teapot interception root'; then echo PRESENT; elif printf '%s\n' "$tp_out" | grep -Eq 'Number of trusted certs|Cert [0-9]+:'; then echo ABSENT; else echo 'UNKNOWN:unrecognised output'; fi; }"#;

/// Maps a query helper's state to one result line. `name` says which step.
fn report(call: &str, name: &str, present: &str, absent: &str) -> String {
    format!(
        "st=\"$({call})\"; case \"$st\" in PRESENT*) echo '{present}';; ABSENT*) echo '{absent}';; *) echo \"UNKNOWN: {name} ($st)\";; esac"
    )
}

/// One command for a mutation and its re-read. `act` runs first. Then the
/// store is read again with `call` (a query helper defined by `helper`), and
/// only that read decides the line: `removed` when the read says ABSENT after
/// a successful `act`, `STILL TRUSTED` when it says PRESENT, `not present`
/// when `act` failed and the read says ABSENT, `UNKNOWN` (after a success) or
/// `FAILED` (after a failure) for any other answer. An exit status alone never
/// prints `removed`.
pub(super) fn mutated(act: &str, helper: &str, call: &str, name: &str, present: &str) -> String {
    format!(
        "if {act}; then ok=1; else ok=0; fi; {helper}; st=\"$({call})\"; case \"$st\" in PRESENT*) echo '{present}';; ABSENT*) if [ \"$ok\" = 1 ]; then echo 'removed: {name}'; else echo 'not present: {name}'; fi;; *) if [ \"$ok\" = 1 ]; then echo \"UNKNOWN: {name} ($st)\"; else echo \"FAILED: {name} ($st)\"; fi;; esac"
    )
}

/// NSS: removes nickname `nick` from database `db` only when it holds exactly
/// this root; rereads afterwards and requires the nickname to be gone. The
/// nickname is read by full SHA-256 immediately before `certutil -D`. The NSS
/// database is the user's own store, so a process of the same user can still
/// race the delete: that is the same trust boundary, and no stronger promise
/// is made.
fn nss_body(db: Literal, nick: &str, root: &Root) -> String {
    let q = teapot_api::shell::word(nick);
    let c = &root.sha256;
    format!(
        "st=\"$(teapot_nss_fp {db} {q})\"; case \"$st\" in PRESENT:{c}) certutil -d sql:{db} -D -n {q}; st=\"$(teapot_nss_fp {db} {q})\"; case \"$st\" in ABSENT) echo 'removed: {nick}';; PRESENT:{c}) echo 'STILL TRUSTED, deletion failed: {nick}';; *) echo \"UNKNOWN after deletion: {nick} ($st)\";; esac;; PRESENT:*) echo 'skipped, holds another certificate: {nick}';; ABSENT) echo 'not present: {nick}';; *) echo \"UNKNOWN: {nick} ($st)\";; esac"
    )
}

fn nss_remove(db: Literal, nick: &str, root: &Root) -> String {
    format!("{NSS_FN}; {}", nss_body(db, nick, root))
}

/// Removes each of `files` only when it holds exactly this root, and says
/// whether the file is gone afterwards. One root shell (`sudo sh -c`) reads
/// the file by full SHA-256; on a match it moves the file aside in its
/// directory, reads what it moved, and deletes that only when it matches too.
/// It says `DELETED` only when that file is gone, and names every file that a
/// step that failed leaves behind (review cr-1novcc, th-zltdu4): Debian's tool
/// reads only `*.crt`, but p11-kit reads any file in its anchor directory. So
/// a file another program puts at the name meanwhile is never deleted: when it
/// was the one moved it gets its name back, or, when that is taken again,
/// stays aside and is named (bn-1k1oh). `-T`: neither name is ever a directory to move
/// into, so a link put at one cannot send the file elsewhere as root.
pub(super) fn remove_files(files: &[String], root: &Root) -> String {
    let list = files
        .iter()
        .map(|f| teapot_api::shell::word(f))
        .collect::<Vec<_>>()
        .join(" ");
    let c = &root.sha256;
    let script = teapot_api::shell::word(&format!(
        "{FILE_FN}; teapot_gone() {{ rm -f -- \"$1\" && [ ! -e \"$1\" ] && [ ! -L \"$1\" ]; }}; \
         st=\"$(teapot_file_fp \"$1\")\"; [ \"$st\" = 'PRESENT:{c}' ] || {{ echo \"$st\"; exit; }}; \
         trap '' HUP INT TERM; \
         t=\"$(mktemp \"$(dirname -- \"$1\")/.teapot-removal.XXXXXX\")\" && [ -n \"$t\" ] || {{ echo \"UNKNOWN:mktemp failed${{t:+ and may have left $t}}\"; exit; }}; \
         mv -fT -- \"$1\" \"$t\" || {{ \
         if [ -s \"$t\" ]; then echo \"UNKNOWN:mv failed, and what it moved is kept as $t\"; \
         elif teapot_gone \"$t\"; then echo 'UNKNOWN:the file could not be moved aside'; \
         else echo \"UNKNOWN:the file could not be moved aside, and an empty file is left as $t\"; fi; exit; }}; \
         if [ \"$(teapot_file_fp \"$t\")\" = 'PRESENT:{c}' ]; then \
         if teapot_gone \"$t\"; then echo DELETED; \
         else echo \"UNKNOWN:it could not be deleted and is now $t, where it may still be trusted\"; fi; \
         elif ln -T -- \"$t\" \"$1\" 2>/dev/null; then \
         if teapot_gone \"$t\"; then echo 'UNKNOWN:the file changed meanwhile and was left'; \
         else echo \"UNKNOWN:the file changed meanwhile and was left, and a second name of it is left as $t\"; fi; \
         else echo \"UNKNOWN:the file changed meanwhile and is kept as $t\"; fi"
    ));
    format!(
        "for f in {list}; do if [ ! -e \"$f\" ]; then echo \"not present: $f\"; continue; fi; out=\"$(sudo sh -c {script} sh \"$f\")\"; case \"$out\" in DELETED) if [ -e \"$f\" ] || [ -L \"$f\" ]; then echo \"FAILED, STILL PRESENT: $f\"; else echo \"removed file: $f\"; fi;; PRESENT:*) echo \"skipped, holds another certificate: $f\";; *) echo \"UNKNOWN: $f ($out)\";; esac; done"
    )
}

/// Reports whether the rebuilt bundle `bundle` still holds this root.
pub(super) fn bundle_check(bundle: &str, root: &Root) -> String {
    let c = teapot_api::shell::word(&root.sha256);
    format!(
        "{BUNDLE_FN}; {}",
        report(
            &format!("teapot_bundle {bundle} {c}"),
            bundle,
            &format!("STILL TRUSTED in {bundle}"),
            &format!("removed from {bundle}"),
        )
    )
}

/// The Fedora bundle: the extracted TLS bundle, which Fedora 44 keeps, and
/// the older `/etc/pki/tls/certs/ca-bundle.crt` only when the first is absent.
/// If neither exists the check reads an unreadable bundle and says UNKNOWN.
/// `present` and `absent` are the two result words.
pub(super) fn fedora_bundle_check(root: &Root, present: &str, absent: &str) -> String {
    let c = teapot_api::shell::word(&root.sha256);
    format!(
        "{BUNDLE_FN}; b=/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem; [ -e \"$b\" ] || b=/etc/pki/tls/certs/ca-bundle.crt; {}",
        report(
            &format!("teapot_bundle \"$b\" {c}"),
            "the Fedora bundle",
            &format!("{present} the Fedora bundle"),
            &format!("{absent} the Fedora bundle"),
        )
    )
}

/// The prologue of every install body. It copies the certificate file to a
/// private temporary file `$src`, then requires that copy to be exactly one
/// certificate with the full SHA-256 printed with the command. If the file
/// changed, or cannot be read, it prints REFUSED, touches no store and leaves
/// the target (the body runs in a subshell, so `exit` ends only that target).
/// Every action after it reads `$src` and never the original path.
///
/// Because the source is pinned, the object an add or copy installs can only
/// be the expected certificate. A later read-back is a check, not a repair,
/// so no rollback is needed.
pub(super) fn pinned(cert: &str, root: &Root, body: &str) -> String {
    let c = &root.sha256;
    format!(
        "( {FILE_FN}; umask 077; src=\"$(mktemp)\" || {{ echo 'REFUSED, no private copy of the certificate'; exit 1; }}; trap 'rm -f \"$src\"' EXIT; cp -- {cert} \"$src\" 2>/dev/null; st=\"$(teapot_file_fp \"$src\")\"; [ \"$st\" = 'PRESENT:{c}' ] || {{ echo \"REFUSED, source certificate changed or unreadable ($st)\"; exit 1; }}; {body} )"
    )
}

/// The source word inside a pinned body.
pub(super) const SRC: &str = "\"$src\"";

/// A pinned system install of the Arch root, checked in the bundle.
pub(super) fn arch_install(cert: &str, root: &Root) -> String {
    let c = teapot_api::shell::word(&root.sha256);
    let bundle = "/etc/ssl/certs/ca-certificates.crt";
    let body = format!(
        "sudo trust anchor --store {SRC}; {BUNDLE_FN}; {}",
        report(
            &format!("teapot_bundle {bundle} {c}"),
            bundle,
            &format!("installed: {bundle}"),
            &format!("FAILED: not in {bundle}"),
        )
    );
    pinned(cert, root, &body)
}

/// A pinned macOS install into `keychain`, checked by the exact SHA-1.
pub(super) fn mac_install(cert: &str, root: &Root, add: &str, keychain: &str) -> String {
    let body = format!(
        "{add} {SRC}; {MAC_KEYCHAIN_FN}; {}",
        report(
            &format!("teapot_mac_keychain {keychain} {}", root.sha1),
            keychain,
            &format!("installed: {keychain}"),
            &format!("FAILED: not in {keychain}"),
        )
    );
    pinned(cert, root, &body)
}

/// NSS install: adds `cert` under `nick` only when the name is free. The same
/// certificate already there is skipped; anything else (another certificate,
/// an unreadable answer) is refused and left as it is. The add is verified.
pub(super) fn nss_install_body(db: Literal, nick: &str, cert: &str, root: &Root) -> String {
    let q = teapot_api::shell::word(nick);
    let c = &root.sha256;
    format!(
        "st=\"$(teapot_nss_fp {db} {q})\"; case \"$st\" in ABSENT) certutil -d sql:{db} -A -t 'C,,' -n {q} -i {cert}; st=\"$(teapot_nss_fp {db} {q})\"; case \"$st\" in PRESENT:{c}) echo 'installed: {nick}';; *) echo \"FAILED: {nick} ($st)\";; esac;; PRESENT:{c}) echo 'already installed: {nick}';; PRESENT:*) echo 'REFUSED, the name holds another certificate, left unchanged: {nick}';; *) echo \"REFUSED, could not read {nick} ($st)\";; esac"
    )
}

pub(super) fn nss_install(db: Literal, nick: &str, cert: &str, root: &Root) -> String {
    format!("{NSS_FN}; {}", nss_install_body(db, nick, cert, root))
}

/// The Firefox install loop over every profile database found.
pub(super) fn firefox_install(cert: &str, root: &Root) -> String {
    format!(
        "{NSS_FN}; n=0; for db in {FIREFOX_PROFILE_GLOBS}; do [ -f \"$db\" ] || continue; n=$((n+1)); d=\"$(dirname \"$db\")\"; echo \"profile: $d\"; {}; done; [ \"$n\" -gt 0 ] || echo 'no cert9.db found in the native, Snap or Flatpak Firefox locations'",
        nss_install_body(PROFILE_DIR, &root.nick, cert, root)
    )
}

/// Copies `cert` to anchor file `file` (a literal path) only when the file is
/// free. The same certificate there is skipped; anything else is refused and
/// left as it is. The copy is verified.
pub(super) fn file_install(cert: &str, file: &str, root: &Root) -> String {
    let c = &root.sha256;
    format!(
        "{FILE_FN}; f={f}; if [ ! -e \"$f\" ]; then sudo install -m 644 {cert} \"$f\"; st=\"$(teapot_file_fp \"$f\")\"; case \"$st\" in PRESENT:{c}) echo \"installed: $f\";; *) echo \"FAILED: $f ($st)\";; esac; else st=\"$(teapot_file_fp \"$f\")\"; case \"$st\" in PRESENT:{c}) echo \"already installed: $f\";; PRESENT:*) echo \"REFUSED, the file holds another certificate, left unchanged: $f\";; *) echo \"REFUSED, could not read $f ($st)\";; esac; fi",
        f = teapot_api::shell::word(file)
    )
}

fn rebuild(command: &str) -> String {
    format!("{command} && echo 'bundle rebuilt' || echo 'FAILED: the bundle was not rebuilt'")
}

fn removal_target(name: &str, covers: &str, scope: &str, commands: Vec<String>) -> RemovalTarget {
    RemovalTarget {
        name: name.to_owned(),
        covers: covers.to_owned(),
        scope: scope.to_owned(),
        commands,
    }
}

fn nicknames(root: &Root) -> Vec<&str> {
    let mut all = vec![root.nick.as_str()];
    all.extend(LEGACY_NICKNAMES);
    all
}

/// Said where a root imported through Firefox's own menu is concerned.
const FIREFOX_MANUAL: &str = "A root imported through Firefox Settings (any profile: native, Snap, Flatpak or elsewhere) has another name and must be removed through Firefox: Settings, Privacy & Security, Certificates, View Certificates, Authorities. Find the teapot root, compare its SHA-256 fingerprint, and delete it. There is no command.";

pub(super) fn linux_removal(cert: &str, root: &Root) -> Vec<RemovalTarget> {
    let nssdb = NSSDB;
    let chromium: Vec<String> = nicknames(root)
        .into_iter()
        .map(|nick| nss_remove(nssdb, nick, root))
        .collect();
    let firefox: Vec<String> = nicknames(root)
        .into_iter()
        .map(|nick| {
            format!(
                "{NSS_FN}; n=0; for db in {FIREFOX_PROFILE_GLOBS}; do [ -f \"$db\" ] || continue; n=$((n+1)); d=\"$(dirname \"$db\")\"; echo \"profile: $d\"; {}; done; [ \"$n\" -gt 0 ] || echo 'UNKNOWN: no cert9.db in the native, Snap or Flatpak Firefox locations'",
                nss_body(PROFILE_DIR, nick, root)
            )
        })
        .collect();
    let arch_bundle = "/etc/ssl/certs/ca-certificates.crt";
    let arch = vec![pinned(
        cert,
        root,
        &mutated(
            "sudo trust anchor --remove \"$src\"",
            BUNDLE_FN,
            &format!(
                "teapot_bundle {arch_bundle} {}",
                teapot_api::shell::word(&root.sha256)
            ),
            arch_bundle,
            &format!("STILL TRUSTED in {arch_bundle}"),
        ),
    )];
    let debian = vec![
        remove_files(
            &[
                super::debian_file(root),
                "/usr/local/share/ca-certificates/teapot-ca.crt".to_owned(),
            ],
            root,
        ),
        rebuild("sudo update-ca-certificates --fresh"),
        bundle_check("/etc/ssl/certs/ca-certificates.crt", root),
    ];
    let fedora = vec![
        remove_files(
            &[
                super::fedora_file(root),
                "/etc/pki/ca-trust/source/anchors/teapot-ca.pem".to_owned(),
            ],
            root,
        ),
        rebuild("sudo update-ca-trust"),
        fedora_bundle_check(root, "STILL TRUSTED in", "removed from"),
    ];
    vec![
        removal_target(
            "chromium",
            "Chromium, Chrome, Edge and Brave on Linux (shared NSS database), current and older teapot names; restart the browser",
            "user",
            chromium,
        ),
        removal_target(
            "firefox",
            "the Firefox profiles with a cert9.db in the native, Snap and Flatpak locations, current and older teapot names; restart Firefox. Profiles elsewhere are not searched",
            "user",
            firefox,
        ),
        removal_target("firefox-settings", FIREFOX_MANUAL, "user", Vec::new()),
        removal_target(
            "system-arch",
            "the system bundle on Arch Linux and derivatives",
            "system",
            arch,
        ),
        removal_target(
            "system-debian",
            "the system bundle on Debian, Ubuntu and derivatives, current and older file names",
            "system",
            debian,
        ),
        removal_target(
            "system-fedora",
            "the system bundle on Fedora, RHEL and derivatives, current and older file names",
            "system",
            fedora,
        ),
    ]
}

pub(super) fn macos_removal(cert: &str, root: &Root) -> Vec<RemovalTarget> {
    let login = "\"$HOME/Library/Keychains/login.keychain-db\"";
    let system = "/Library/Keychains/System.keychain";
    let sha1 = &root.sha1;
    // The trust settings are read by name: `dump-trust-settings` has no hashes.
    let trust_step = |remove: &str, flag: &str, domain: &str| {
        pinned(
            cert,
            root,
            &mutated(
                remove,
                MAC_TRUST_FN,
                &format!("teapot_mac_trust {flag}"),
                &format!("{domain} trust settings"),
                &format!(
                    "STILL TRUSTED (by name): the {domain} trust settings still list a teapot root; run security dump-trust-settings {flag} and delete it"
                ),
            ),
        )
    };
    let keychain_step = |delete: &str, keychain: &str, name: &str| {
        mutated(
            &format!("{delete} -Z {sha1} {keychain}"),
            MAC_KEYCHAIN_FN,
            &format!("teapot_mac_keychain {keychain} {sha1}"),
            name,
            &format!("STILL TRUSTED in {name}"),
        )
    };
    let user = vec![
        trust_step("security remove-trusted-cert \"$src\"", "", "user"),
        keychain_step("security delete-certificate", login, "the login keychain"),
    ];
    let admin = vec![
        trust_step(
            "sudo security remove-trusted-cert -d \"$src\"",
            "-d",
            "admin",
        ),
        keychain_step(
            "sudo security delete-certificate",
            system,
            "the System keychain",
        ),
    ];
    vec![
        removal_target(
            "login-keychain",
            "the login keychain and your user trust settings",
            "user",
            user,
        ),
        removal_target(
            "system-keychain",
            "the System keychain and the admin trust settings (`add-trusted-cert -d` wrote them)",
            "system",
            admin,
        ),
    ]
}

/// Windows: no commands. Matching by hand against both fingerprints is the
/// only check teapot can describe without running anything it has not seen.
pub(super) fn windows_removal(root: &Root) -> Vec<RemovalTarget> {
    vec![removal_target(
        "windows",
        &format!(
            "Manual. Run certmgr.msc and open Trusted Root Certification Authorities, Certificates; do the same in certlm.msc for Local Computer (an administrator prompt). Find \"teapot interception root\", open it, and on Details compare Thumbprint (SHA-1) with {} and SHA-256 with {}. Delete only an exact match. There is no command.",
            root.sha1, root.sha256
        ),
        "user",
        Vec::new(),
    )]
}

fn mobile_removal(root: &Root) -> Vec<RemovalTarget> {
    let fp = &root.sha256;
    vec![
        removal_target(
            "android",
            &format!(
                "Settings, Security, Encryption & credentials, User credentials: open the teapot root, compare its SHA-256 fingerprint with {fp}, and remove it. There is no command."
            ),
            "user",
            Vec::new(),
        ),
        removal_target(
            "ios",
            &format!(
                "Settings, General, VPN & Device Management: open the teapot profile, compare the fingerprint with {fp}, and remove it; also check Certificate Trust Settings. There is no command."
            ),
            "user",
            Vec::new(),
        ),
    ]
}

/// The removal steps for every platform. `cert` is a shell word naming a file
/// that holds exactly this root; every command acts only on that fingerprint.
pub(super) fn removal_groups(cert: &str, root: &Root) -> Vec<RemovalGroup> {
    vec![
        RemovalGroup {
            platform: "linux".to_owned(),
            targets: linux_removal(cert, root),
        },
        RemovalGroup {
            platform: "macos".to_owned(),
            targets: macos_removal(cert, root),
        },
        RemovalGroup {
            platform: "windows".to_owned(),
            targets: windows_removal(root),
        },
        RemovalGroup {
            platform: "mobile".to_owned(),
            targets: mobile_removal(root),
        },
    ]
}
