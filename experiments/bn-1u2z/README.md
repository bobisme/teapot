# bn-1u2z reproducible index prototypes

This directory is a standalone experiment. It does not change Teapot's
production schema or index. `alternatives.patch` is SHA-256
`010eb423cc8c0fcddd3ddbf2dee5b20cebfe7d5bb889fbe325b3919e29737c2f`.
Apply it **only in a fresh Maw experiment workspace** at the same base as
bn-1u2z to enable two bench-only features. `git apply --check` passed against
main `3666d3ea` after the experiment source was stashed. The SQL copy here
has SHA-256 `12a8ddbd5bfd618fc277361e90e0e964a951da4219ab84022d3675542e212798`.

The patch is deliberately unmerged: enabling `bench-body-full` in an ordinary
binary would change its expected schema-11 definition and prevent it from
opening normal projects. Reproduction requires an isolated workspace and
the original control binary built before applying the patch. Do not use
`--all-features` to build a release binary with this patch.

```sh
# In the fresh, isolated Maw workspace, before applying the patch:
cargo bench --locked -p teapot-store --bench store_100k --no-run

git apply --check experiments/bn-1u2z/alternatives.patch
git apply experiments/bn-1u2z/alternatives.patch
cargo bench --locked -p teapot-store --bench store_100k \
    --features bench-body-full --no-run

# The separate crate is intentionally outside the root workspace. It uses
# the patch's bench-extract feature, and its own locked Tantivy dependency.
cd experiments/bn-1u2z
cargo test --locked
```

`qualified.py --control PATH --full PATH --out target/bn-1u2z-repeat`
uses those two prebuilt binaries in control/full/full/control order. It waits
for ten quiet one-second load, CPU PSI and project-device samples before each
run, and writes a raw benchmark log plus host samples to the workspace target.
Each normal benchmark exit removes its new project and backup. The retained
diagnostic project under `target/store-100k-bench/` is separate from these
repeats. If a later preflight times out after earlier arms completed, resume
with `--arms full,control --start-number 3` and the same `--out` directory;
completed arm logs are not overwritten.

`bn-1u2z-probe build PROJECT INDEX_DIR` builds a disposable Tantivy side
index from SQLite's authoritative body rows. `verify` checks its commit
fingerprint and document count, refusing a stale or missing side index. Its
query probe compares the actual SQLite and Tantivy flow-ID sets after exact
body confirmation. `verify` is a read-only check; `build` creates a new index
directory. This is a recovery experiment, not a production side-index
protocol. See [the report](../../notes/m6-5-fts-design.md) for the limits.

[`evidence.tar.gz`](evidence.tar.gz) retains the raw diagnostic logs, the first
failed 600-second preflight, and every log, preflight, host-sample and metadata
file from the later balanced repeats. Its SHA-256 is
`36c03a6d790fd066a5ffdefbd8517576d86bcd5702568f2032aa39de7254f3d5`.
Inspect its members with `tar -tzf evidence.tar.gz` and read an individual
file with `tar -xOzf evidence.tar.gz evidence/repeat-2/7-full.log`. The archive
was checked byte for byte against all 32 raw files before replacing them.
The large disposable SQLite projects and Tantivy index directories are
omitted; the generator and probe recreate them.
