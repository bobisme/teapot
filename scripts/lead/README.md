# Lead scripts (bn-2024)

The tech lead's merge tooling, moved here from a scratchpad in RAM so that it
survives a reboot. Run them from the trunk (the repo root); they find the
repository from their own location, so a workspace's copy is never needed.

| Script | What it does | Locks it takes |
|---|---|---|
| `land.sh <bone> <message>` | Syncs the bone's workspace onto main, refuses conflict headers and markers (it regenerates conflicted CLI snapshots and commits them), refuses a workspace that is not on top of main, refuses changes to protected infra (`.github/`, `.config/`, `scripts/`, `justfile`, `rust-toolchain*`, `deny.toml`) unless `ALLOW_INFRA=1`, then checks (below), merges with `maw ws merge --destroy`, confirms the merge commit is on main, and closes the bone with `bn done`. | `teapot-land.lock` for the whole run (one land at a time: a merge rebases sibling workspaces on disk); the check runs in the land slot of `lock.sh`. |
| `lock.sh <command…>` | Runs a heavy build in one of five build slots (the first free one; waits 5 s and tries again when all are taken). Called from `land.sh` it uses a slot of its own, so a merge never waits behind workers' builds. | `teapot-build.lock`, `.2` … `.5`, or `teapot-build.lock.land` |
| `start.sh <bone>…` | For each bone: stakes the rite claim as `$AGENT`, creates the workspace from main, copies the build seed into its `target/` (`scripts/seed.sh into`), and marks the bone doing. | none (the seed copy holds `~/.cache/teapot-seed/.lock` shared while it copies) |

## When the check is skipped

`land.sh` runs `just check` in the workspace unless one of these holds:

- Docs only: every file that differs from main is `README.md`, `AGENTS.md`,
  another top-level `*.md`, or under `notes/` or `docs/`, and `notes/plan.md`
  is not among them (a CLI test reads it). Read from the diff, never from the
  caller.
- Already checked: `target/.check-ok` in the workspace holds the tree of the
  workspace's `HEAD` and nothing is uncommitted. `just check`
  (`scripts/check.sh`) writes that stamp: one line, the tree of the working
  directory as `git add -A` would commit it, written only when the check passed
  and the tree was the same before and after it; it removes the stamp when it
  starts, so a failed or interrupted check leaves none. Any sync that changes
  the tree, or any later edit, makes the stamp stale and the check runs.

## Settings

| Variable | Default | Used by |
|---|---|---|
| `AGENT` | `teapot-gyf0rt` | `start.sh` (the rite claim) |
| `TEAPOT_LOCK_DIR` | `/tmp/claude-1000` (locks may be in RAM) | `land.sh`, `lock.sh`; keep the default while any older copy of these scripts is in use, so both take the same locks |
| `TEAPOT_LEAD_LOGS` | `~/.cache/teapot-lead/logs` | `land.sh`: `land-<bone>.log` (the check) and `.log.regen` (snapshot regeneration) |
| `TEAPOT_ROOT` | the repository holding this directory | all three |
| `ALLOW_INFRA` | unset | `land.sh`: `1` lands a bone that changes protected infra on purpose |
| `LAND_COAUTHOR` | the lead's co-author line | `land.sh`: trailer of the snapshot regeneration commit |

`prewarm.sh` (it built each new workspace's tests in a spare slot) was not
moved: the seed copy in `start.sh` replaces it.
