# Capture and intercept

The capture guide explains project setup, the CA, browser setup, proxy modes
and stopping the listener. Use the intercept guide to pause, edit, forward or
drop HTTP requests. Rewrite rules handle repeatable edits. See
[Scope, hallpass and playpen](scope.md) for enforcement.

```sh
teapot guide capture
teapot guide inspect
teapot guide replay
teapot guide intercept
teapot guide rules
```

## Trusting and removing the CA

Use `teapot browser <url>` first. It runs a throwaway profile that trusts the
CA by key pin. It installs no certificate on your system.

Run `teapot ca install` only for an external client. It prints the commands
and runs none of them. Each install step first copies the
certificate file to a private temporary file and requires the copy to be
exactly one certificate with the SHA-256 printed with the command. If the file
changed (for example after `teapot ca regenerate`), the step prints `REFUSED`
and changes no store. Every action then uses that copy, so the installed object
can only be the expected certificate. Each step adds the root only
when its name is free (a certificate store nickname or an anchor file name). The
same certificate there is skipped ("already installed"). Any other certificate,
or an answer it cannot read, is refused and left unchanged, with the reason
printed. After an add or copy it reads the entry back and prints `FAILED`
unless the full SHA-256 matches. Anyone who holds the CA private key can forge TLS
certificates for every site wherever that root is trusted. Install the root
only where you need it, keep the teapot data directory private, and remove the
root when you are done.

For a phone or another device, `teapot proxy setup --address ADDR` serves the
setup page and the certificate on one address you choose, for a few minutes.
`teapot proxy qr` shows its URL as a QR code for the phone's camera. See
[Phone setup](phone-setup.md).

### Removing the CA

`teapot ca install` prints a removal list for each target, and
`teapot ca removal` prints the lists for every platform: Linux, macOS, Windows
and a note for Android and iOS. Pass `--certificate <file>` to print them for
a saved old root, for example one under `retired/` in the CA directory, or on
another machine that holds a copy. The commands run nothing by themselves. You
run them on each machine and device where the root was installed.

Linux and NSS stores are matched by full SHA-256, macOS by the certificate's
exact SHA-1 hash (`security delete-certificate -Z`); Windows is manual. A command
removes a store entry only after it has read that entry and found that exact
fingerprint. The result lines use one vocabulary:

- `removed`: the deletion ran, and a re-read in the same command confirmed it
  is gone. The exit status of a tool alone never prints `removed`.
- `not present`: the store was queried successfully and the root is not there.
- `skipped`: the entry holds another certificate, or a file holds more than one
  object, so nothing was deleted.
- `STILL TRUSTED`: the root is still in the store.
- `FAILED`: a deletion or rebuild step failed.
- `UNKNOWN`: a tool is missing, a query failed, or the output could not be
  read, so nothing is known.

Anything other than `removed` or `not present` means the root may still be
trusted. Fix the cause and run the step again. Compare the fingerprint with
`teapot ca show` first. Do not delete roots that teapot did not install.

The lists cover the current names and the names older teapot versions used:

- NSS database for Chromium, Chrome, Edge and Brave on Linux
  (`~/.pki/nssdb`): the nicknames
  `teapot interception root <first 16 hex digits of the SHA-256>`,
  `teapot interception root` and `teapot`.
- Firefox profiles that hold a `cert9.db` in the native
  (`~/.mozilla/firefox/*/`), Snap (`~/snap/firefox/common/.mozilla/firefox/*/`)
  and Flatpak (`~/.var/app/org.mozilla.firefox/.mozilla/firefox/*/`) locations,
  with the same three nicknames. The output names each profile it searched,
  and says `UNKNOWN` if it found none. Profiles elsewhere are not searched.
- A root imported through Firefox Settings has another name, in any profile.
  Remove it through Firefox: Settings, Privacy & Security, Certificates, View
  Certificates, Authorities. Find the teapot root, compare its SHA-256
  fingerprint, and delete it. This is a separate manual step; no printed
  command does it.
- Arch Linux: `sudo trust anchor --remove <certificate file>`, run only when
  the file holds that fingerprint.
- Debian and Ubuntu: `/usr/local/share/ca-certificates/teapot-ca-<fp16>.crt`
  and the older `teapot-ca.crt`, then `sudo update-ca-certificates --fresh`.
- Fedora and RHEL: `/etc/pki/ca-trust/source/anchors/teapot-ca-<fp16>.pem`
  and the older `teapot-ca.pem`, then `sudo update-ca-trust`. The check reads
  `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem` (the only bundle file on
  Fedora 44) and falls back to `/etc/pki/tls/certs/ca-bundle.crt` only when the
  first is absent. If neither exists the result is `UNKNOWN`. The install step
  runs the same check after `update-ca-trust`.
- macOS login keychain: `security remove-trusted-cert <file>`, then
  `security delete-certificate -Z <SHA-1> <keychain>`.
- macOS system keychain: `sudo security remove-trusted-cert -d <file>`, which
  removes the admin trust settings that `add-trusted-cert -d` wrote, then
  `sudo security delete-certificate -Z <SHA-1> /Library/Keychains/System.keychain`.
- Windows: manual, with no command. Run `certmgr.msc` (Current User) and
  `certlm.msc` (Local Computer), open Trusted Root Certification Authorities,
  find `teapot interception root`, open Details, and compare Thumbprint (SHA-1)
  and SHA-256 with the two values printed. Delete only an exact match.
- Android and iOS: remove the user certificate or profile in Settings after
  comparing its fingerprint.

The result lines above follow one rule. `removed` or `not present` is printed
only when the query command itself succeeded, its output was parsed, and the
full fingerprint is absent. A missing tool (`certutil`, `openssl`, `awk`,
`security`), a failing command, empty or unparseable output, or an unreadable
store prints `UNKNOWN` with the step name. A match prints `STILL TRUSTED`. A
file is acted on only when it is exactly one certificate, proved by a round
trip through `openssl x509` (PEM must reproduce the file, DER must be
byte-identical); anything else, such as trailing text or a second certificate,
prints `UNKNOWN:not-a-single-certificate` and is never deleted. NSS exports
pass the same gate.

- Each deleting step is one command: the mutation, then the re-read of that
  store. A failed mutation prints `FAILED`, or `not present` if the re-read
  finds the root absent. A mutation that exits 0 while the re-read still finds
  the root prints `STILL TRUSTED`. macOS has one line for the trust settings
  and one for the keychain; Arch has one line for the bundle.
- Linux system steps check the rebuilt bundle. It reads the whole
  bundle, parses every certificate with `openssl`, and compares full
  fingerprints. An empty or unreadable bundle, or a certificate it cannot
  parse, is `UNKNOWN`.
- A removal that hands a certificate file to a privileged tool (Arch
  `trust anchor --remove`, macOS `remove-trusted-cert`) first copies the file
  to a private temporary file and pins it to the fingerprint, as install does.
  The tool reads only that copy, so a file swapped after the command was
  printed, or while `sudo` waits for a password, is refused. The Debian and
  Fedora anchor files are read by full SHA-256 and deleted inside one
  `sudo sh -c`, so nothing changes between the check and the delete.
- The NSS database is your own store. The step reads the nickname by full
  SHA-256 immediately before `certutil -D`, but a process that runs as you can
  still race that delete: it has the same trust boundary as the database.
- NSS steps re-read the certificate with `certutil` after deleting it.
  Only certutil's "Could not find cert" counts as not present.
  NSS answers a nickname query with every certificate that has the same
  subject. A regenerated root has the same subject as the old one, so while
  both are installed the query returns two certificates and the step prints
  `UNKNOWN:not-a-single-certificate`. Remove the old root before you install
  the new one.
- macOS steps check the keychain for the SHA-1 with `security find-certificate
  -a -Z`. Exit status 44 (errSecItemNotFound, no certificate in the keychain)
  counts as absent; any other failure is `UNKNOWN`. `security
  dump-trust-settings` (and `-d` for the admin domain) prints names, not
  hashes, so that check looks for the teapot name. Exit status 0 with a
  recognised listing is an answer, and a failure counts as absent only with the
  text "No Trust Settings were found".
- Windows has no printed command and no check: you compare both fingerprints
  by hand.

### The root's key

teapot makes its root with an ECDSA P-384 key. Older versions made P-256 roots.
`teapot ca show` and `teapot doctor` name the key type; in JSON it is `key_type`
(`ecdsa-p384` or `ecdsa-p256`).

A P-256 root keeps working, and teapot never replaces it by itself: every device
that trusts it would stop trusting teapot. New roots use P-384 because a root is
trusted for three years, and current guidance for CA keys is P-384 or stronger.
The dates browsers have announced for P-256 CA keys (15 March 2027) are for public
CAs. They do not cover a root you installed yourself
([Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/),
[Edge](https://learn.microsoft.com/en-us/microsoft-edge/web-platform/site-impacting-changes),
[Firefox](https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/Hz2eddjL68c),
[Apple](https://github.com/apple/apple-root-program/blob/main/policy.md); read on
2026-12-24).

To change a P-256 root to P-384:

1. Run `teapot ca regenerate`. It prints the removal steps for the old root.
2. On each device that trusts the old root, run those steps and check that each
   prints `removed` or `not present`.
3. Install the new root there: `teapot ca install`, or `teapot proxy setup` for a
   phone.

Do not leave out step 2. The old root stays trusted on a device until you remove
it there, and whoever has its key can still forge certificates for that device. `teapot browser` needs none of this: it takes the new root at its next
start.

teapot does not make roots with a post-quantum key (ML-DSA), because not every
client accepts one yet. As of 2026-12-24:

| Client | A private root with an ML-DSA key |
|---|---|
| Chrome | Yes, since Chrome 150, June 2026 ([FAQ](https://googlechrome.github.io/chromerootprogram/cqrp/faq/)) |
| Firefox | Only in Nightly; planned for Firefox 164, 26 January 2027 ([tracker](https://hadamard.com/post-quantum-tracker/firefox/)) |
| Safari | No ([Cloudflare's list](https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/)) |
| Android apps | No documentation found |
| OpenSSL, and curl built with it | Yes, since OpenSSL 3.5.0, 8 April 2025 ([changes](https://github.com/openssl/openssl/blob/openssl-3.5.5/CHANGES.md), [curl](https://pqc.directory/curl/)) |
| rustls with aws-lc-rs | Yes, by default since 0.23.44, 7 September 2026 ([release](https://github.com/rustls/rustls/releases/tag/v/0.23.44)) |

### Regenerating the CA

`teapot ca regenerate` does not revoke the old root. It replaces the files in
teapot's data directory. The old root stays trusted in every store where you
installed it, and a copy of the old private key can still forge certificates
there. So a regeneration is only a remedy once you also remove the old root
from every store, on every machine and device that trusted it.

Before it replaces the CA, `teapot ca regenerate` saves the old public
certificate (never the key) as `retired/<sha256>.pem` in the CA directory. It
writes the file atomically. If a file by that name already exists, it must
hold the same certificate, or nothing is replaced. The command prints, and
returns in the JSON `removal` field, the removal steps for that exact
certificate for every platform (Linux and NSS stores by full SHA-256, macOS by
exact SHA-1 hash, Windows manual). `teapot ca removal --certificate` prints them
again later.

If the current certificate is missing, unreadable, malformed, or holds more
than one object, teapot cannot tell which root clients trust.
`teapot ca regenerate` then refuses and changes nothing. With `--force` it
replaces the CA anyway. The JSON then has `old_root: "unidentified"` and
`removal: []`, and no commands are printed, because cleanup cannot be generated
or verified. If you still have the old certificate (from a device, a backup or
a browser export), run `teapot ca removal --certificate <file>` on it.
Otherwise remove every root named teapot by hand in each store. Install the new
root only after the old one is gone, so the two are never trusted together.
