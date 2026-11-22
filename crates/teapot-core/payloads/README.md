# Bundled payload lists

Small lists that `teapot fuzz --payloads list:<name>` can use without a file.
They are compiled into the binary (`include_str!`), so the file names here
are the list names. `teapot guide fuzz` lists them with their sizes, and a
test keeps this directory and that guide in step.

Rules for every list:

- Small and purposeful. A larger list is a path away: `--payloads <file>`.
- Written for teapot, from generic and well-known strings. Do not copy a
  third-party wordlist: its licence would then need a line in
  THIRD-PARTY-NOTICES and a row in `notes/m5-layout.md`.
- The file starts with `#` header lines: what the list is for and where its
  strings came from. The header ends at the first line that does not start
  with `#`. Blank lines are skipped. Every other line is one payload.
- No real credentials, tokens or hostnames.
- Nothing destructive: no statement that removes or changes data, no command
  that runs on the target, no sleep longer than a few seconds (time payloads
  use 2 seconds).
