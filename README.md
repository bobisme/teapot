# teapot

![Teapot — Intercept, inspect, and replay HTTP traffic. A hooded figure catches the stream from a giant floral teapot in a bowl above a vaulted cistern.](docs/teapot.webp)

teapot is a terminal intercepting proxy for testing the security of web
applications: a command-line tool and a TUI that sit between a client and a
server, record the traffic, and let you inspect, replay and modify it.

Status: pre-alpha, nothing usable yet.

## Licence

teapot's own code is licensed under either of

- MIT licence ([LICENSE-MIT](LICENSE-MIT))
- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))

at your option.

teapot binaries also include two components, the `asupersync` async runtime and
the `frankentui` (`ftui`) terminal UI library, which are licensed under the MIT
licence plus an "OpenAI/Anthropic Rider". The rider is not part of teapot's
licence and applies only to those two components. It grants no rights to OpenAI,
Anthropic or their affiliates, and restricts those parties' use of any binary
that includes them. The full text is in [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES),
which must ship with every binary. See [docs/licensing.md](docs/licensing.md).
