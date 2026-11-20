# M1: overhead of one region per connection

Bone bn-1kw. Plan 5.4 says: one region per connection by default; measure its
overhead against one shared region on spike 1's load shape, and fall back to
the shared region only if it costs over 5 % of throughput.

**Result: it costs 54 % of throughput with a new connection per request, so the
engine uses the shared region (`RegionMode::Shared`).** With keep-alive the
difference is inside the noise.

## How it was measured

- Test: `crates/teapot-engine/tests/engine.rs`, `region_overhead` (ignored).
  Run with
  `cargo test --release -p teapot-engine --locked --test engine region_overhead -- --ignored --nocapture`
  (oha on `PATH` or in `OHA`; `REGION_BENCH_SECS` sets the length of a run,
  default 8).
- Server: `listener::serve` with the production `Dispatcher` (its HTTP/1
  stand-in answers `501` locally, so this measures the accept loop, the
  regions and the head parser, with no upstream), 4 worker threads, epoll,
  backlog 1024, cap 512, on 127.0.0.1.
- Load: oha 1.14.0, 50 connections, keep-alive and `--disable-keepalive` (spike
  1's two shapes), three rounds per mode, alternating which mode goes first.
- Machine: 64 cores, Linux 7.2.8, release build, 2026-11-19. Other work was
  running on the machine, so single runs vary by up to ±20 %. The means are
  what counts.

## Numbers (requests per second)

The first form opened the region inside the accept loop
(`open_child_region(..).await` before each spawn):

| Shape | Per connection | Shared | Cost |
|---|---|---|---|
| keep-alive | 590 675, 437 655, 610 615 (mean 546 315) | 417 723, 473 666, 626 943 (mean 506 111) | −7.9 % (noise) |
| new connection per request | 81 280, 78 937, 65 315 (mean 75 177) | 226 311, 195 408, 207 088 (mean 209 602) | **64.1 %** |

The second form opens the region in the connection's own task, so the accept
loop never waits on it. This is the code that is kept for `PerConnection`:

| Shape | Per connection | Shared | Cost |
|---|---|---|---|
| keep-alive | 382 970, 412 871, 609 486 (mean 468 442) | 430 721, 544 258, 420 959 (mean 465 313) | −0.7 % (noise) |
| new connection per request | 99 209, 85 342, 104 548 (mean 96 366) | 205 965, 201 497, 218 578 (mean 208 680) | **53.8 %** |

## Why

In asupersync 0.6.2, `Cx::open_child_region` does not create the region
itself. It queues a `RegionCommand::Create` on the runtime's spawn mailbox,
and the runtime applies the command and resolves a slot that the opening
future waits on. Closing works the same way. That is two trips through one
runtime-wide queue per connection. This cost hardly shows when connections
are long-lived, but it dominates when every request is a new connection.
teapot cannot change this; it would need a cheaper region path in asupersync.

## What the fallback gives up, and what it keeps

- Kept: shutdown still cancels every connection at once (they are all tasks
  of one child region of the engine), and a cancelled connection ends on
  `Interrupted` (lab: `shutdown_cancels_connections_which_end_on_interrupted_without_retrying`).
- Kept: a client that leaves ends its own upstream work. That never depended
  on regions: the connection task watches the client and drops the upstream
  stream (lab: `a_client_leaving_mid_body_ends_its_task_and_closes_the_upstream`).
- Lost: a task that a connection spawns is not cancelled automatically when
  the connection ends. Until per-connection regions come back, code that
  spawns per-connection tasks (bn-2g9 pipeline, bn-3cn tunnels) must hold the
  handles and cancel them when it ends.
- `RegionMode::PerConnection` stays in the code. The same lab tests run in
  both modes (`*_per_connection_regions`), so switching back is a one-line
  change in `engine.rs` if asupersync makes regions cheaper. Re-run
  `region_overhead` after an asupersync upgrade.
