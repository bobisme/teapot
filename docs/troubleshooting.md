# Troubleshooting

Start with `teapot doctor` to inspect the installation, runtime directory and
project status. The report names its checks and suggests fixes. The
housekeeping guide covers configuration, CA maintenance and backups.

```sh
teapot guide refused
teapot guide housekeeping
teapot doctor --help
```

A running scan that has sent nothing for 30 seconds says why in `teapot scan
status`. The `waiting` field gives the idle time and what its requests wait
on, for example a timing hold that drains the host. `scan start --wait`
adds "nothing sent for N s" to its progress line.

See [Supported platforms and known limits](limits.md) for prerequisites.
Review captures before sharing them because they may contain credentials or
application data.
