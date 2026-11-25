# Scripts, agents and troubleshooting

Lua hooks and commands can extend a project. `teapot guide scripts` covers
creating, checking, trusting and loading scripts; project scripts require trust
by digest. `teapot guide lua-api` describes the exposed API.

For machine use, `teapot guide agents` explains JSON envelopes and exit codes.
Use command help and `teapot schema <command>` to discover argument and result
shapes. Read errors and their suggested fixes before retrying an operation.

Run `teapot doctor` to check the installation. `teapot guide refused` explains
scope and stop refusals, and `teapot guide housekeeping` covers settings,
backups and the CA. Do not share project databases or unredacted captures
without considering the credentials and application data they may contain.
