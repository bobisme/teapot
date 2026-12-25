//! `guide [topic]`: task recipes, end to end.
//!
//! Owner: bn-2nv.
//!
//! A topic is a short sequence of real command lines with a comment on each,
//! for one task ("capture traffic", "read what was captured"). The recipes are
//! data here, so the tests can hold them to the same rules as the help
//! examples: every command line parses with the real argument parser, every
//! command a recipe names is registered, and every registered command is in
//! some recipe, so a new command cannot be left out of the guide.
//!
//! The command runs the same in the CLI's own process and in an engine (it
//! reads no project), so the handler is written once for every context.

use std::fmt::Write as _;
use std::future::{Future, ready};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::all;
use crate::registry::{
    ArgHint, Command, CommandError, CommandInfo, CommandSpec, Example, Handler, Reply, reason,
};

/// The command's dotted name.
pub const NAME: &str = "guide";

/// One step of a recipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step {
    /// What the step does and when to take it.
    pub comment: &'static str,
    /// A command line that works as written, starting with `teapot `.
    pub command: &'static str,
}

/// A recipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Topic {
    /// The name `teapot guide <name>` takes.
    pub name: &'static str,
    /// Title.
    pub title: &'static str,
    /// One line: what it gets done.
    pub summary: &'static str,
    /// The steps, in order.
    pub steps: &'static [Step],
}

const fn step(comment: &'static str, command: &'static str) -> Step {
    Step { comment, command }
}

/// Every recipe, in the order `teapot guide` lists them.
pub const TOPICS: &[Topic] = &[
    // bn-1mdq: the demo tour. The launcher supplies the origin and project;
    // examples use placeholders rather than implying a fixed port or path.
    Topic {
        name: "demo",
        title: "Practice against the bundled local app",
        summary: "start the loopback-only practice target and work through the tour",
        steps: &[
            step(
                "Start the demo in one terminal; leave it running. Its JSON names the project, loopback URL and proxy. In the commands below replace PROJECT with that project and ORIGIN with the URL's http://127.0.0.1:PORT (without /app/demo). Use the proxy address for browser traffic; no external target is needed. In another terminal run teapot --project PROJECT --tour; the checklist stays docked under the view while its keys work: t makes it one line or hides it, T shows every step in full",
                "teapot demo --print-url --json",
            ),
            step(
                "Add a rule for login POSTs. Adding the rule enables intercept. Fetch ORIGIN/app/login through the printed proxy with curl --noproxy '' -x http://PROXY and extract the hidden csrf_token value. In a background curl POST through that proxy send form fields username=bob, password=bob-pass-1, csrf_token=TOKEN, next=/app/account and save response headers to a private file. It waits in the queue; use the queue's id below",
                "teapot intercept rules add 'path:/app/login method:POST' --project PROJECT",
            ),
            step(
                "Wait for the held login and read its id",
                "teapot intercept queue list --wait --json --project PROJECT",
            ),
            step(
                "Edit the destination and forward it; replace the example 1 with the held id",
                "teapot intercept queue resume 1 --set form:next=/app/messages --project PROJECT",
            ),
            step(
                "Stop pausing requests before the other exercises",
                "teapot intercept off --project PROJECT",
            ),
            step(
                "Create an order flow with a JSON body; remember its id for the next command's example 1",
                "teapot requests send POST ORIGIN/v1/orders --header 'Content-Type: application/json' --body '{\"items\":[{\"qty\":1}]}' --project PROJECT",
            ),
            step(
                "Replay the order with a negative quantity; replace the example 1 with the returned flow id",
                "teapot flows replay 1 --set json:items[0].qty=-1 --project PROJECT",
            ),
            step(
                "Capture a deterministic IDOR request: the fixed demo step keeps deliberately varying fields stable while Alice's record is returned to Bob",
                "teapot requests send GET 'ORIGIN/app/race/record-idor/alice?as=bob&step=2' --project PROJECT",
            ),
            step(
                "From the login response's Set-Cookie header copy only the sid value (without sid= or attributes) to a private absolute-path file",
                "teapot sessions create bob --origin ORIGIN --domain 127.0.0.1 --cookie sid=@/absolute/path/sid.txt --project PROJECT",
            ),
            step(
                "Compare the captured endpoint with Bob as the reference and anonymously",
                "teapot authz compare 'path:/app/race/record-idor/*' --reference bob --sessions bob,anon --wait --project PROJECT",
            ),
            step(
                "Inspect the comparison",
                "teapot authz matrix --project PROJECT",
            ),
            step(
                "Capture a request to the practice app home page",
                "teapot requests send GET ORIGIN/app/demo --project PROJECT",
            ),
            step(
                "Inspect the captured request and response",
                "teapot flows show @last --project PROJECT",
            ),
            step(
                "Capture a coupon request with a fresh id; remember it for the race command's example 1. The next step resets the practice app so the captured coupon is unused for the race",
                "teapot requests send POST ORIGIN/app/race/coupon/tour/redeem --project PROJECT",
            ),
            step(
                "Reset the local practice app's state (including its sessions and coupons); this leaves captured flows intact",
                "teapot requests send POST ORIGIN/app/_reset --project PROJECT",
            ),
            step(
                "Race the captured coupon flow, not the reset flow; replace the example 1 with its flow id",
                "teapot flows race 1 --times 20 --once --yes --project PROJECT",
            ),
            step(
                "List findings and choose an id",
                "teapot findings list --project PROJECT",
            ),
            step(
                "Read that finding; replace the example 1 with the chosen finding id",
                "teapot findings show 1 --project PROJECT",
            ),
            step(
                "Export the report",
                "teapot findings export --as markdown --output /absolute/path/report.md --project PROJECT",
            ),
            step(
                "Optional, to practise a pass: stop the demo with the command in the last step, write a hallpass pass that lists address 127.0.0.1 and the demo's port (the port in its URL), then start the same demo project again with the pass. The project resumes with its flows and sessions and keeps its port while that port is free. The demo's traffic stays on loopback whatever the pass allows",
                "teapot demo --pass /absolute/path/engagement.pass.toml --print-url --json",
            ),
            step(
                "When finished, stop the demo and its loopback target",
                "teapot proxy stop --project PROJECT",
            ),
        ],
    },
    Topic {
        name: "start",
        title: "Set up a project and check the installation",
        summary: "make a project, check that teapot can run here, learn the commands",
        steps: &[
            step(
                "Check the installation; every failed check names its fix",
                "teapot doctor",
            ),
            step(
                "Which build is this (put it in bug reports)",
                "teapot version",
            ),
            step(
                "Make a project here (a .teapot directory; safe to repeat)",
                "teapot projects init",
            ),
            step("See it", "teapot projects show"),
            step("Every project teapot knows", "teapot projects list"),
            step("Where the settings live", "teapot config path"),
            step(
                "Every setting that can be set, with its type, default, range and when a change takes effect (a word or a `*` pattern narrows it)",
                "teapot config keys",
            ),
            step(
                "The commands, with their effect and destructive level",
                "teapot schema",
            ),
            step(
                "Any command's own help has examples and an agent workflow",
                "teapot flows list --help",
            ),
            step(
                "Scans use endpoints already in history. To record a POST form, submit it through the proxy, send the form with `teapot requests send`, or import a HAR with `teapot flows import`. Check history for the POST request",
                "teapot flows list 'host:app.example.test method:POST'",
            ),
        ],
    },
    Topic {
        name: "capture",
        title: "Capture traffic through the proxy",
        summary: "start the engine, use the built-in browser or trust the CA for another client, send traffic through it, stop it",
        steps: &[
            step(
                "The CA that signs intercepted certificates",
                "teapot ca show",
            ),
            step(
                "A browser already set up to use it. It trusts the CA by key pin in a throwaway profile, with no system install, so start here",
                "teapot browser https://app.example.test/",
            ),
            step(
                "For an external client only, how to trust the CA on this machine. Anyone holding the CA private key can forge TLS certificates for every site wherever the root is trusted: install it only where needed, keep the teapot data directory private, and remove the root when done (the output lists the removal commands)",
                "teapot ca install",
            ),
            step(
                "Remove a root from the trust stores when done, or an old root after a regenerate (`--certificate` takes a saved old certificate; every command acts only on that exact certificate (Linux and NSS stores by full SHA-256, macOS by exact SHA-1 hash; Windows is manual) and prints one of removed, not present, skipped (holds another certificate), STILL TRUSTED, FAILED or UNKNOWN; anything but removed or not present means the root may still be trusted)",
                "teapot ca removal",
            ),
            step(
                "Write the certificate to a file for another tool",
                "teapot ca export ./teapot-ca.pem",
            ),
            step(
                "Start the engine in the background",
                "teapot proxy start --detach --listen 127.0.0.1:8080",
            ),
            // bn-1wcr: proxy setup.
            step(
                "A phone or another device: serve the setup page and the certificate on one address of this machine it can reach, for a few minutes, under a random path (you confirm the address; --yes without a terminal; refused under enforcement). Open the printed URL on the device, then point its proxy at the proxy listener",
                "teapot proxy setup --address 192.168.1.20 --yes",
            ),
            // bn-2id7: proxy qr.
            step(
                "Then show that URL as a QR code for the phone's camera (`teapot guide phone` has the steps for Android, iOS and a desktop)",
                "teapot proxy qr",
            ),
            // bn-3rgp: browser approve.
            step(
                "A browser.path in config.toml runs only once approved. `teapot doctor` shows it as not approved with this exact command (its path and digest), which works with no terminal; at a terminal, `teapot browser --approve-config` does the same",
                "teapot browser approve /opt/chrome/chrome --digest 3f1c... --yes",
            ),
            step(
                "Or run one command through it. A flow that a script hook or a rule edited is a request teapot changed, so it is sent only to a destination in scope (the refusal you meet first): `teapot scope suggest` lists what to add",
                "teapot run -- curl -s https://app.example.test/",
            ),
            // M4 (notes/m4-layout.md): listener modes, one slot per bone.
            // bn-ouw4: proxy start --mode (and proxy.mode).
            step(
                "The listener mode is regular unless you choose one (`--mode`, or `teapot config set proxy.mode`); a mode change needs a restart, and `proxy status` shows the mode it runs in",
                "teapot proxy start --detach --mode regular",
            ),
            // bn-arg6: reverse mode.
            step(
                "Or put teapot in front of one target: every request on the listener (TLS or plain) goes there with the target's Host (`--keep-host` sends the client's); CONNECT and absolute-form requests get 400, redirects are not rewritten, and a target the pass does not permit stops the start",
                "teapot proxy start --detach --mode reverse:https://app.example.test",
            ),
            // bn-24i0: upstream mode through the pass gate.
            step(
                "Behind a corporate proxy, send everything through it (credentials only from TEAPOT_UPSTREAM_PROXY_AUTH=user:password, never in the URL); with a pass attached the proxy's own address must be on it, and `pass show` says what playpen can still see",
                "teapot proxy start --detach --mode upstream:http://corp-proxy.example.test:3128",
            ),
            step("Is it healthy", "teapot proxy status --json"),
            step(
                "After a disk or writer failure, restart capture",
                "teapot proxy capture resume",
            ),
            step("Stop it", "teapot proxy stop"),
        ],
    },
    Topic {
        name: "intercept",
        title: "Intercept and edit a request",
        summary: "pause a request, read it, send it edited or drop it",
        steps: &[
            step(
                "Intercepting pauses traffic that passes through the proxy; an edit may only send it to hosts in scope",
                "teapot scope add app.example.test",
            ),
            step(
                "Pause the requests to look at (a filter, as in `flows list`)",
                "teapot intercept rules add 'host:app.example.test method:POST'",
            ),
            step(
                "Is intercepting on, and what is paused",
                "teapot intercept status",
            ),
            step(
                "Wait for a paused flow (the client's connection is held until you decide)",
                "teapot intercept queue list --wait --json",
            ),
            step("Read it whole", "teapot intercept queue show 1 --json"),
            step(
                "Check an edit first; the flow stays paused",
                "teapot intercept queue resume 1 --set json:qty=-1 --dry-run --json",
            ),
            step(
                "Let it go, edited (an edit aimed out of scope exits 4 and names the `scope add` fix)",
                "teapot intercept queue resume 1 --set json:qty=-1",
            ),
            step("Read what the origin answered", "teapot flows show @last"),
            step(
                "Or drop a paused flow: the client gets no answer from the origin",
                "teapot intercept queue drop 1",
            ),
            step("Read the intercept rules", "teapot intercept rules list"),
            step("Stop pausing on one", "teapot intercept rules remove 1"),
            step("Turn every intercept rule off", "teapot intercept off"),
            step("And on again", "teapot intercept on"),
        ],
    },
    Topic {
        name: "rules",
        title: "Change traffic as it passes",
        summary: "rewrite headers and bodies automatically with rules, and approve file-reading ones",
        steps: &[
            step(
                "Rules only touch hosts in scope",
                "teapot scope add example.test --subdomains",
            ),
            step(
                "Add a header to one host's requests",
                "teapot rules add set-header host:api.example.test 'X-Test: 1'",
            ),
            step(
                "Anti-cache: remove the request's conditional ETag header",
                "teapot rules add set-header - If-None-Match --remove --name anti-cache-etag",
            ),
            step(
                "Anti-cache also removes the request's modified-since condition",
                "teapot rules add set-header - If-Modified-Since --remove --name anti-cache-modified",
            ),
            step(
                "Anti-compression: ask the origin for an uncompressed response",
                "teapot rules add set-header - 'Accept-Encoding: identity' --name anti-compression",
            ),
            step(
                "See the rules in run order, with the flows each matched",
                "teapot rules list",
            ),
            step("Switch a rule off, or on again", "teapot rules toggle 1"),
            step(
                "Switch anti-cache off or on by toggling both of its rules separately",
                "teapot rules toggle anti-cache-etag",
            ),
            step(
                "Toggle the second anti-cache rule too",
                "teapot rules toggle anti-cache-modified",
            ),
            step(
                "Switch anti-compression off or on separately",
                "teapot rules toggle anti-compression",
            ),
            step("Delete a rule", "teapot rules remove 1"),
            step(
                "A map-local rule reads a file, so you approve it at a terminal (level 3: exit 4 elsewhere)",
                "teapot rules approve fixture",
            ),
            step("Withdraw that approval", "teapot rules revoke fixture"),
        ],
    },
    Topic {
        name: "replay",
        title: "Replay with a change and compare",
        summary: "send a captured request again with one value changed, then diff the two",
        steps: &[
            step(
                "Replays are originated traffic: the target must be in scope",
                "teapot scope add app.example.test",
            ),
            step(
                "Find a flow worth trying",
                "teapot flows list host:app.example.test method:POST --limit 5",
            ),
            step("Read it", "teapot flows show 412"),
            step(
                "Check what it would send, what scope says (`would_refuse`) and what it would cost; nothing is sent",
                "teapot flows replay 412 --set json:items[0].qty=-1 --dry-run --json",
            ),
            step(
                "Send it with one value changed; the new flow's parent is 412",
                "teapot flows replay 412 --set json:items[0].qty=-1",
            ),
            step("See what changed", "teapot flows diff 412 @last"),
            step(
                "Or send the stored bytes exactly, uncorrected",
                "teapot flows replay 412 --as-sent",
            ),
            step(
                "A request that was never captured: preview it",
                "teapot requests send POST https://app.example.test/api/items --body '{\"qty\":1}' --dry-run",
            ),
            step(
                "Send it (scope and the pass still decide). Exit 2 `outcome-unknown` means bytes were written and no answer came: the server may have acted on it, so look at the target before sending it again (`teapot flows show` of the flow says so, with the `teapot flows replay` that sends it again); teapot does not send it again by itself",
                "teapot requests send POST https://app.example.test/api/items --body '{\"qty\":1}'",
            ),
            // bn-1gah: a reference for a reply that may be lost.
            step(
                "If you must be able to learn what happened when the reply is lost (a script, an agent), give the send a reference of your own; --run groups it with other referenced work; a second send with the same reference is refused and sends nothing",
                "teapot requests send POST https://app.example.test/api/items --body '{\"qty\":1}' --ref order-7 --run order-batch",
            ),
            step(
                "Reply lost: recover with the lookup, never by sending again (refused, completed with its flows, in-progress, or uncertain with what is known)",
                "teapot requests lookup order-7",
            ),
            step(
                "Read the current members and receipt-backed aggregate of the run; there is no close operation, so later members change later snapshots",
                "teapot runs show order-batch --json",
            ),
            step("Compare the two sends", "teapot flows diff @-1 @last"),
        ],
    },
    Topic {
        name: "refused",
        title: "Why was my request refused",
        summary: "read a refusal, fix it with the command it names, and lift a stop",
        steps: &[
            step(
                "An empty scope refuses everything: exit 4, and the error names the fix",
                "teapot requests send GET https://app.example.test/health",
            ),
            step("What is in scope", "teapot scope list"),
            // bn-1wd5: scope suggest.
            step(
                "Not sure what to add: offers from what you browsed and from the pass's hostnames, each with its exact command",
                "teapot scope suggest",
            ),
            step(
                "The fix it names: put the host in scope",
                "teapot scope add app.example.test",
            ),
            step(
                "Preview a send: `would_refuse` says what scope would answer, and nothing is sent",
                "teapot requests send GET https://app.example.test/health --dry-run",
            ),
            step(
                "Scope is not the pass: would the pass allow that destination, and if not why",
                "teapot pass check app.example.test:443",
            ),
            step(
                "Take the names the pass lists, after reviewing them with --dry-run",
                "teapot scope add --from-pass --dry-run",
            ),
            step("Then add them", "teapot scope add --from-pass"),
            step(
                "Everything refused after a stop (revoked pass, window end, operator): the engine's state",
                "teapot proxy status --json",
            ),
            step(
                "Halt every job and all traffic teapot sends, at once",
                "teapot stop --json",
            ),
            step(
                "After a pass stop: fix the pass (re-attach a valid one), then lift the stop; resume refuses while the pass is still revoked or expired",
                "teapot resume",
            ),
            step(
                "Take one entry out of scope again",
                "teapot scope remove app.example.test",
            ),
            step("Or empty the scope", "teapot scope clear"),
        ],
    },
    Topic {
        name: "inspect",
        title: "Read what was captured",
        summary: "find flows, read one, follow new ones, take them elsewhere",
        steps: &[
            step(
                "The newest flows, filtered",
                "teapot flows list host:app.example.test status:5xx --limit 20",
            ),
            step(
                "The first flow that completed (an error flow has no response to work from)",
                "teapot flows list state:complete --order oldest --limit 1",
            ),
            // bn-272e: noise classes.
            step(
                "Leave out browser telemetry, analytics and static assets (the `noise` class given at capture; this command never hides them by itself, and an advice line counts the noise shown). `noise:telemetry`, `noise:static`, `noise:browser` and `noise:any` select one",
                "teapot flows list noise:none",
            ),
            step(
                "The [noise] keys, with their types, defaults and when a change takes effect",
                "teapot config keys noise",
            ),
            step(
                "Class more traffic as noise (`noise.extra`), or protect a host from it (`noise.never`). A rule for the path `/` also covers a URL with nothing after the host. A change applies to flows captured after the engine restarts",
                "teapot config set noise.never '[\"analytics.target.example\"]'",
            ),
            step(
                "One flow in full; bodies are cut with the command to get the rest",
                "teapot flows show 412",
            ),
            step(
                "Only the response headers of the newest flow",
                "teapot flows show @last --part headers",
            ),
            step(
                "Follow new flows as they finish (needs the engine)",
                "teapot flows tail host:app.example.test",
            ),
            step(
                "A curl command to replay it (complete: it keeps cookies and Authorization)",
                "teapot flows export 412 --as curl",
            ),
            step(
                "A redacted HAR to share",
                "teapot flows export host:app.example.test --output ./app.har",
            ),
            step(
                "The shape of what `flows list --json` prints",
                "teapot schema flows list --json",
            ),
            // bn-24ts: flows values.
            step(
                "See which tags, sessions or hosts the project holds",
                "teapot flows values tag",
            ),
            // bn-2p7: flows import.
            step(
                "Read a HAR from a browser or another tool as flows (nothing is sent)",
                "teapot flows import ./capture.har --tag browser",
            ),
            // bn-pfv: flows tag|note|delete.
            step(
                "Tag flows to come back to (then `flows list tag:todo`)",
                "teapot flows tag 412 todo",
            ),
            step(
                "Write down what you found",
                "teapot flows note 412 'token is reflected in the error page'",
            ),
            step(
                "See what a delete would remove, then delete (off a terminal it needs --yes)",
                "teapot flows delete host:ads.example.com --dry-run",
            ),
            // bn-3g0: decode, encode.
            step(
                "Find out what an encoded value is",
                "teapot decode eyJ1c2VyIjoiYWxpY2UifQ==",
            ),
            step(
                "Encode a changed value again",
                "teapot encode '{\"user\":\"bob\"}' --as base64",
            ),
        ],
    },
    Topic {
        name: "limits",
        title: "Supported platforms, known limits and engagement controls",
        summary: "attach a pass, pin names, check what a target would be allowed",
        steps: &[
            step(
                "Check your build's target and features. Supported platforms, browser qualification, protocol limits and workarounds are in the repository's docs/limits.md",
                "teapot version --json",
            ),
            step(
                "Attach the engagement's pass file",
                "teapot pass attach engagement.pass.toml",
            ),
            step("How teapot applies it", "teapot pass show"),
            step(
                "Would this target be allowed, and why not",
                "teapot pass check app.example.test:443",
            ),
            step(
                "Names the pass lists that could be pinned",
                "teapot hosts suggest",
            ),
            step(
                "Pin a name to the address the pass allows",
                "teapot hosts add app.example.test=192.0.2.10",
            ),
            step("What is pinned", "teapot hosts list"),
            step("Unpin it", "teapot hosts remove app.example.test"),
            step(
                "Start the engine under the pass, with its policy locked",
                "teapot proxy start --pass engagement.pass.toml --enforce --detach",
            ),
            step(
                "Detach the pass (refused while the policy is locked)",
                "teapot pass detach --yes",
            ),
        ],
    },
    Topic {
        name: "housekeeping",
        title: "Settings, backups and the CA",
        summary: "change settings, back a project up and verify it, replace the CA",
        steps: &[
            step("Every setting and its value", "teapot config list"),
            step("Read one", "teapot config get proxy.port"),
            step(
                "Change one (written atomically)",
                "teapot config set proxy.port 9090",
            ),
            step("Remove it again", "teapot config unset proxy.port"),
            step(
                "After editing config.toml by hand, tell the engine",
                "teapot config reload",
            ),
            step("Copy the project", "teapot projects backup ~/backups/acme"),
            step(
                "Check the copy is whole (exit 3 means damage)",
                "teapot projects verify --project ~/backups/acme",
            ),
            step("Preview replacing the CA", "teapot ca regenerate --dry-run"),
            step("Replace it", "teapot ca regenerate --yes"),
            step(
                "Preview deleting a project",
                "teapot projects remove --dry-run",
            ),
            step("Delete it", "teapot projects remove --yes"),
        ],
    },
    // M3 (notes/m3-layout.md): the scripts recipe, one walk (bn-61zf): write
    // a command script, check it, load it, call it; then a project script
    // and its trust; then what to do when a script is not running. The
    // tests in `tests/cli/m3_surface.rs` run every step.
    Topic {
        name: "scripts",
        title: "Extend teapot with Lua scripts",
        summary: "write, check, load, trust and call a script; fix one that is untrusted, disabled or in error",
        steps: &[
            // bn-2wv9: scripts new.
            step(
                "Write a command script from a commented template (`hook` makes a t.on script for live traffic instead). It goes to ~/.config/teapot/scripts/, which needs no approval; this one defines `orders count` and `orders probe`",
                "teapot scripts new command orders",
            ),
            // bn-26nu: scripts check.
            step(
                "After editing, check it for syntax and API mistakes: static, it never runs a line (safe on an untrusted script) and sees only names written out in the source, so a clean result is not a proof. Findings that are errors exit 3",
                "teapot scripts check orders",
            ),
            step(
                "Every field you can call, where it works (hooks, commands or both) and what it does; `scripts check` reads the same table",
                "teapot guide lua-api",
            ),
            step(
                "Scripts load into a running engine, which reads them at start-up",
                "teapot proxy start --detach",
            ),
            // bn-3j1u: scripts list|reload|run.
            step(
                "After every edit, load the new revision (all scripts load together; one that fails to load keeps its previous revision running). A flow a hook edited is a request teapot changed, so it needs its destination in scope or it is refused: `teapot scope suggest` lists what to add",
                "teapot scripts reload",
            ),
            step(
                "See what the engine did with each script: `state` is running, error, untrusted, disabled, overridden or (no engine) not-loaded",
                "teapot scripts list",
            ),
            // bn-6keo: script commands.
            step(
                "The commands your scripts define (t.command), with their arguments. They are not in `teapot schema`: this is where an agent reads their shape. Each runs as `teapot orders count` (`--help` and `--json` work like a built-in's) while the engine that loaded it runs",
                "teapot commands list --json",
            ),
            // bn-hnd4: lua eval.
            step(
                "Try one line of Lua against the running engine (level 2: --yes off a terminal; refused while the policy is locked, unless the engine was started with --allow-eval: then it runs in a Lua state of its own that can only read)",
                "teapot lua eval 'return 1 + 1' --yes",
            ),
            step(
                "Or run a file once as a job, without installing it as a script",
                "teapot scripts run ./probe.lua",
            ),
            // bn-1s43: scripts trust|untrust.
            // (bn-2o5i: the first form.)
            step(
                "A script that travels with the project goes in .teapot/scripts/ and runs only after it is trusted. Write one with --in-project",
                "teapot scripts new hook add-debug-header --in-project",
            ),
            step(
                "See what the project script would run: file, digest, first lines, what it registers, and the diff since it was trusted (nothing runs until trusted)",
                "teapot scripts trust add-debug-header --dry-run",
            ),
            step(
                "A person trusts exactly that digest at a terminal (one --digest per name, in the order of the names; an agent cannot trust a script the first time)",
                "teapot scripts trust add-debug-header --digest 3f1c...",
            ),
            // bn-1s43: re-trust at level 2, and --follow.
            step(
                "After it changed: re-trust exactly the diff you read (level 2, --yes off a terminal)",
                "teapot scripts trust add-debug-header --changed --digest 3f1c... --yes",
            ),
            step(
                "While writing it, a person lets the engine load each saved change until it stops",
                "teapot scripts trust add-debug-header --follow",
            ),
            step("See what is trusted", "teapot scripts approvals"),
            step(
                "Withdraw the trust",
                "teapot scripts untrust add-debug-header",
            ),
            // The three states that are not running.
            step(
                "A script that does not run: `error` (the message, file and line are in the row: fix the file, then `scripts reload`), `untrusted` (a project script nobody trusted: trust it as above) or `disabled` (its hooks failed 20 times in a row; `last_failure` says what: fix it, then `scripts reload` enables it and zeroes the counters)",
                "teapot scripts list --json",
            ),
            step(
                "The hooks' health per script and per event (`health.scripts`: calls, errors, limit hits, timeouts, p95)",
                "teapot proxy status --json",
            ),
            step(
                "The [lua] limits, with their defaults, ranges and when a change takes effect",
                "teapot config keys lua",
            ),
            step(
                "Change one (the engine reads it at start). The instruction limit is always on and has a cost: it makes loop-heavy Lua about 2.5 times slower (10 M instructions take about 23 ms, not 9 ms) and adds about 75 ns to each small hook call, and there is no per-script opt-out",
                "teapot config set lua.disable-after-failures 50",
            ),
            step(
                "Stop ends running script commands and jobs at once; hooks are not jobs and keep running on relayed traffic",
                "teapot stop",
            ),
        ],
    },
    Topic {
        name: LUA_API,
        title: "The Lua API reference",
        summary: "every field of t and of flow objects: where it works, how it is called, what it does",
        steps: &[
            step(
                "Start a script that uses it (the template shows the common calls in comments)",
                "teapot scripts new hook my-hook",
            ),
            step(
                "Check the names you wrote against this reference (static: it never runs the script)",
                "teapot scripts check my-hook",
            ),
            step(
                "The same reference as data: one row per field",
                "teapot guide lua-api --json",
            ),
        ],
    },
    // M4 (notes/m4-layout.md): five recipes. Each command bone adds its steps
    // under its own slot; bn-slr6 orders each into one walk, drops the
    // placeholder first step if the walk no longer needs it, and makes a
    // test run every step against the testbed.
    Topic {
        name: "sessions",
        title: "Test a login form",
        summary: "capture a login as a session, check it, and send requests as it",
        steps: &[
            step(
                "Log in once in a browser through the proxy, then find the login request (with scope set, `flows list in:scope` also offers `sessions capture` for a login or bearer token no session holds; the TUI shows the same offer on its offer row)",
                "teapot flows list 'method:post'",
            ),
            // bn-17hn: sessions capture.
            step(
                "See what capturing that login would store: the cookies it set, its password as a session secret, a login macro of references",
                "teapot sessions capture alice --from @last --dry-run",
            ),
            step(
                "Capture it: the session alice and its login macro",
                "teapot sessions capture alice --from @last",
            ),
            step(
                "Or capture the next login you make through the proxy (needs a running engine)",
                "teapot sessions capture carol --wait --timeout 300",
            ),
            // bn-2m4t: manual browser clearance revocation.
            step(
                "Drop a browser clearance when you want the exact host to challenge again",
                "teapot clearances drop app.example.test",
            ),
            // bn-4rt6: sessions create|list|show|use|remove.
            step(
                "Or store a login you have as a file: the value comes from the file, and its headers go only to the origin named",
                "teapot sessions create bob --origin https://app.example.test --domain app.example.test --cookie sid=@sid.txt",
            ),
            step(
                "See every session and which is the default",
                "teapot sessions list",
            ),
            step(
                "Check what is stored: names, counts and origins, never values",
                "teapot sessions show alice",
            ),
            step(
                "Let its headers go to one more origin (without it they are never sent there)",
                "teapot sessions set alice --add-origin https://api.example.test",
            ),
            // bn-2pcb: sessions check.
            step(
                "Check it is still logged in; with no rule, a logged-out rule is proposed (2 units)",
                "teapot sessions check alice --url https://app.example.test/app/account --dry-run",
            ),
            step(
                "Send as it by default (agents: pass --session instead)",
                "teapot sessions use alice",
            ),
            // bn-2ife: --session on flows replay and requests send.
            step(
                "Send a new request as a session (agents: always pass --session, so the result does not depend on the project default); the result names the session and any header its origins kept off",
                "teapot requests send GET https://app.example.test/app/account --session alice",
            ),
            step(
                "Replay a captured flow as a session (`--session anon`: with no credentials)",
                "teapot flows replay 412 --session alice",
            ),
            step(
                "Replay it as recorded, past the project default: the result's session is {\"name\": null, \"source\": \"flag\"}",
                "teapot flows replay 412 --session none --json",
            ),
            // bn-k64x: sessions resume.
            step(
                "A session logged out again straight after its login is paused: once the reason is dealt with, make it active again (it does not log in or test it)",
                "teapot sessions resume alice --dry-run",
            ),
            step(
                "Stop sending as a default session",
                "teapot sessions use --none",
            ),
            step(
                "Throw a session and its values away (needs --yes off a terminal)",
                "teapot sessions remove bob --dry-run",
            ),
        ],
    },
    Topic {
        name: "authz",
        title: "Find IDORs",
        summary: "replay requests as two sessions and as nobody, then read the matrix",
        steps: &[
            step(
                "The requests to compare: browse as one user first",
                "teapot flows list 'host:app.example.test'",
            ),
            // bn-yur1: authz compare.
            step(
                "Count what replaying them as bob and as nobody costs (2 units per endpoint plus one per session). The compare takes the newest flow of each endpoint shape; --all takes every flow the filter matches, and costs as much per flow. A dry run previews only the run with the same filter and flags (--all, --methods, --reference, --sessions)",
                "teapot authz compare 'host:app.example.test' --sessions bob,anon --dry-run",
            ),
            step(
                "Replay them and read one line per endpoint and session (`same` marked `check` is the one to look at)",
                "teapot authz compare 'host:app.example.test' --sessions bob,anon --wait",
            ),
            // bn-10kq: authz matrix.
            step(
                "Read every stored result as a grid of endpoints by session, surprising rows first (`So`: an endpoint seen only in another session's traffic that this one gets)",
                "teapot authz matrix 'host:app.example.test' --sessions alice,bob,anon",
            ),
            step(
                "Read one cell's two answers side by side: the reference flow and the session's (compare and the matrix give the IDs)",
                "teapot flows diff 401 412",
            ),
        ],
    },
    Topic {
        name: "macros",
        title: "Record and replay a multi-step action",
        summary: "record a sequence, check what correlation explained, run and verify it",
        steps: &[
            step(
                "The requests of the action, as captured",
                "teapot flows list 'host:app.example.test'",
            ),
            // bn-1752: macros record|stop|create.
            step(
                "Start recording, keeping credentials in a session",
                "teapot macros record checkout --session alice",
            ),
            step(
                "Do the action in the browser, then write the macro",
                "teapot macros stop",
            ),
            step(
                "Or write one from flows already captured",
                "teapot macros create checkout --from 401,405,412 --session alice --dry-run",
            ),
            // bn-211n: macros check.
            step(
                "Check a macro against its recorded flows: what no response explains, what is broken; nothing is sent (exit 3 when anything is)",
                "teapot macros check checkout --flows 401,405,412",
            ),
            // bn-2mm2: macros list|show|remove.
            step(
                "The project's macros, and which are verified",
                "teapot macros list",
            ),
            step(
                "One macro: steps, what each reads and substitutes, references",
                "teapot macros show checkout",
            ),
            // bn-3v8u: macros run.
            step(
                "What a run would send and cost, then run it as a session",
                "teapot macros run checkout --session alice --dry-run",
            ),
            // bn-1ocx: macros verify.
            step(
                "Run it twice and compare: what would break tomorrow, state-changing steps sent twice (needs --yes off a terminal); success writes the verified marker and rewrites the file in canonical TOML (comments and hand formatting are not kept)",
                "teapot macros verify checkout --session alice --yes",
            ),
            // bn-wyh7: flows replay --macro NAME --step N.
            step(
                "Test one step with a tampered value: the steps before it run fresh, then the edited step is sent (nothing is sent with --dry-run)",
                "teapot flows replay --macro checkout --step 3 --session alice --set json:qty=-1 --dry-run",
            ),
            step(
                "Delete a macro file (needs --yes off a terminal)",
                "teapot macros remove checkout --dry-run",
            ),
        ],
    },
    Topic {
        name: "crawl",
        title: "Crawl a site",
        summary: "crawl in scope over HTTP or in a browser, as a session, within a budget",
        steps: &[
            step(
                "A crawl never leaves the scope: put the site in it first",
                "teapot scope add app.example.test",
            ),
            // bn-32p3: crawl start|status|stop (HTTP mode).
            step(
                "What a crawl would send and cost (logout and delete links are never requested; robots.txt is read, never obeyed)",
                "teapot crawl start https://app.example.test/ --mode http --session alice --dry-run",
            ),
            step(
                "Crawl as a session; the job id comes back at once",
                "teapot crawl start https://app.example.test/ --mode http --session alice --max-requests 500 --ref guide-crawl",
            ),
            step(
                "Its progress: pages, frontier, shapes, refused, avoided, units",
                "teapot crawl status --json",
            ),
            step("Stop it", "teapot crawl stop"),
            // bn-186x: referenced job accounting.
            step(
                "Verify every Hallpass debit the referenced crawl made, including charged, used and unused units",
                "teapot jobs lookup guide-crawl",
            ),
            step("What it found", "teapot sitemap show app.example.test"),
            // bn-35go: crawl start --from-api.
            step(
                "Given an API description (`teapot api import`), request its GET, HEAD and OPTIONS operations, values from its examples, never its credentials; --api-methods all adds POST, PUT, PATCH and DELETE after a confirmation that counts them per method and origin",
                "teapot crawl start --from-api all --session alice --dry-run",
            ),
            // bn-3572, bn-2jcp: the mode guess.
            step(
                "Give no --mode and the crawl guesses from the first page (a JavaScript shell and a Chromium found: browser, in the same job; else http) and says which and why; --mode http or --mode browser forces one, and mode_guess in the result shows the reason, what the page held and the override commands",
                "teapot crawl start https://app.example.test/ --session alice --wait",
            ),
            // bn-11yf: crawl start --mode browser.
            step(
                "The browser's flags, without launching it",
                "teapot crawl start https://app.example.test/ --mode browser --dry-run --json",
            ),
            step(
                "A single-page app: crawl it in a headless browser (its sandbox always on; slow by design, about 25 loads a page; logout and delete buttons are never clicked)",
                "teapot crawl start https://app.example.test/ --mode browser --session alice --max-actions 200 --wait",
            ),
            // bn-32o40, bn-34q2l: browser visit.
            step(
                "Load one page as a session in a fresh browser, click and wait, and see what its scripts call, with the context the browser reports (world, origin, frame, top); every request is a flow, anything off the page's origin is refused (docs/browser-visit.md)",
                "teapot browser visit https://app.example.test/board/7 --session alice --action click=#show --action wait=500 --binding s1 --call probe-token --json",
            ),
            // bn-19mi: jobs list|stop.
            step(
                "See what the jobs are doing and how finished ones ended",
                "teapot jobs list",
            ),
            step(
                "Stop a running job by its id from the list, or every job",
                "teapot jobs stop --all",
            ),
        ],
    },
    Topic {
        name: "sitemap",
        title: "Inspect captured endpoints and parameters",
        summary: "see endpoints with sitemap show and parameters with params list",
        steps: &[
            step(
                "Everything captured for the site, as flows",
                "teapot flows list 'host:app.example.test'",
            ),
            // bn-ybs6: sitemap show.
            step(
                "The endpoints seen so far, as a tree",
                "teapot sitemap show app.example.test",
            ),
            // bn-3hnr: api import (bn-3907's `api` topic may take it over).
            step(
                "Add the operations of an API description you were given (OpenAPI, Swagger, Postman or a saved GraphQL schema): the tree then lists the ones no captured flow has reached as `unseen`",
                "teapot api import ./openapi.yaml",
            ),
            // bn-2u1k: api infer (bn-3907's `api` topic may take it over).
            step(
                "Write an OpenAPI description of what the captured flows show (teapot's own scans and fuzzing are not read; credentials are never an example)",
                "teapot api infer app.example.test --output api.json",
            ),
            step(
                "The flows of one endpoint (the shape key is in the JSON)",
                "teapot flows list shape:s1-0123456789abcdef0123456789abcdef",
            ),
            // bn-9y70: params list.
            step(
                "Every parameter seen, where it appears and sample values (credentials masked)",
                "teapot params list --host app.example.test",
            ),
            // bn-2bvs: params discover (the `discover` topic, bn-1m2s, has the whole recipe).
            step(
                "Find query parameters and headers one request reads but never shows: the worst-case request count first, nothing sent",
                "teapot params discover 412 --class query,header --dry-run",
            ),
            step(
                "Send batches of candidate names and halve each one that changes the answer; a name is found only alone and confirmed",
                "teapot params discover 412 --class query --seed 7",
            ),
        ],
    },
    // bn-1m2s: what a params discover run records.
    Topic {
        name: "discover",
        title: "Find hidden parameters, and read what a run recorded",
        summary: "params discover: what it costs, what counts as found, the leads and evidence it leaves",
        steps: &[
            step(
                "Pick a recorded flow of the endpoint (a GET or HEAD one; any other method needs --methods all)",
                "teapot flows list host:app.example.test --limit 5",
            ),
            step(
                "The cost first: the most requests the run can send (controls, batches halved down to single names, a confirmation of each), beside the units your pass has left. Nothing is sent",
                "teapot params discover 412 --class query,header --dry-run",
            ),
            step(
                "Run it. Each send is one unit of your pass. A name is found only when it changes the answer alone and again on one confirmation; noisy, interacting or unconfirmed names are listed inconclusive with a reason and are never called discovered",
                "teapot params discover 412 --class query --seed 7",
            ),
            step(
                "The evidence of one name: its probe and confirmation flows (flow IDs and the outcome, never a page's text)",
                "teapot flows show 431",
            ),
            step(
                "Each found name is one lead (rule params.discovered), merged by endpoint, point and name: a run again, or traffic that later carries the name, updates it and never raises a second",
                "teapot leads list --rule params.discovered",
            ),
            step(
                "The lead: the job, the reference, control and probe flows",
                "teapot leads show 7",
            ),
            step(
                "The inventory marks the name discovered and links the lead; a name no flow carried shows with no observed counts",
                "teapot params list --name debug",
            ),
            step(
                "What the job found, and what it could not judge, by reason",
                "teapot jobs show 12",
            ),
        ],
    },
    // M5 (notes/m5-layout.md): the recipes "scan what you browsed", "race a
    // coupon", "export a report", "follow the top lead" and "fuzz a
    // parameter". m5_guide.rs runs every step of each against the testbed.
    Topic {
        name: "scan",
        title: "Scan what you browsed",
        summary: "plan, estimate and run a scan of history within a budget, then read what it found",
        steps: &[
            step(
                "A scan starts from history: browse the site through the proxy, then see what was captured",
                "teapot flows list 'host:app.example.test'",
            ),
            step(
                "What a scan of it would test and cost, beside what the pass has left (sends nothing)",
                "teapot scan start https://app.example.test/ --dry-run",
            ),
            step(
                "Recheck the captured flows without sending traffic. Enabled passive checks also run on capture, and their findings are in `teapot findings list`",
                "teapot scan start 'host:app.example.test' --passive --wait",
            ),
            step(
                "Run the active checks within a budget and wait; exit 3 on a high finding or an incomplete scan",
                "teapot scan start https://app.example.test/ --max-requests 1500 --wait --fail-on high --yes",
            ),
            step(
                "How far the latest scan got: endpoints done, requests sent, findings",
                "teapot scan status",
            ),
            step(
                "Stop a scan that is still running: nothing more is sent, and the result says what ran and what did not (one that has already ended says how it ended and exits 0; exit 1 only when no scan ever ran)",
                "teapot scan stop",
            ),
            // bn-3w0b: scan start --macro.
            step(
                "Scan one step of a recorded macro: the steps before it run first, every request carries fresh tokens (a macro that uses a session's secrets runs only as that session)",
                "teapot scan start --macro checkout --step 4 --macro-each request --methods all --session alice --dry-run",
            ),
            step(
                "What a standard scan runs: the active and passive checks of that profile",
                "teapot checks list --profile standard",
            ),
            step(
                "Read what it found (the findings topic goes on from here)",
                "teapot findings list",
            ),
            step(
                "Find which headers, cookies and parameters a request needs (the upper bound first)",
                "teapot flows minimise 412 --dry-run",
            ),
            step(
                "Send it with parts left out, once each, and read what is needed",
                "teapot flows minimise 412 --yes",
            ),
        ],
    },
    Topic {
        name: "race",
        title: "Race a coupon",
        summary: "send one request many times at the same moment and see whether a one-time action works twice",
        steps: &[
            step(
                "Find the request that redeems the coupon (it was captured when you used the coupon once)",
                "teapot flows list 'method:post path:/app/race/coupon/*/redeem'",
            ),
            step(
                "Count the requests before sending any (the pass's units left beside it)",
                "teapot flows race 412 --times 20 --dry-run",
            ),
            step(
                "Redeem it 20 times at the same moment; a finding if more than one succeeds",
                "teapot flows race 412 --times 20 --once --yes",
            ),
            step(
                "Read the finding it made (the id is in the result)",
                "teapot findings show 1",
            ),
            step(
                "Read the race job's stored outcome groups and timing, finding or not (the job id is in the result)",
                "teapot jobs show 1",
            ),
        ],
    },
    Topic {
        name: "findings",
        title: "Export a report",
        summary: "read, verify and close findings, then export a report for the people who approved the test",
        steps: &[
            step(
                "The flows behind any finding",
                "teapot flows list has:finding",
            ),
            step(
                "The open findings, duplicates grouped, with counts by severity",
                "teapot findings list",
            ),
            step(
                "One finding: where, how sure, its evidence flows (the id is in the list)",
                "teapot findings show 1",
            ),
            step(
                "The smallest request that shows it, complete, as teapot and curl lines to run again",
                "teapot findings repro 1",
            ),
            step(
                "After a fix, send it once: reproduces, fixed, changed or blocked",
                "teapot findings repro 1 --verify",
            ),
            step(
                "Not a problem: dismiss it with a reason; it stays dismissed when found again",
                "teapot findings dismiss 2 --reason \"accepted risk\"",
            ),
            step(
                "Judged fixed by reading the change: close it as fixed, with a reason",
                "teapot findings fix 1 --reason \"escaped in release 1.8\"",
            ),
            step(
                "Closed wrongly or the fix did not hold: open it again, with a reason",
                "teapot findings reopen 1 --reason \"the fix did not hold\"",
            ),
            step(
                "Gate a run on what is left: exit 3 when an open high or worse remains",
                "teapot findings list --fail-on high",
            ),
            step(
                "Export a redacted report for the people who approved the test (a relative path is relative to the directory you run it in)",
                "teapot findings export --as markdown --output report.md",
            ),
            step(
                "The same findings as SARIF, for a code-scanning upload",
                "teapot findings export --as sarif --output findings.sarif",
            ),
        ],
    },
    Topic {
        name: "leads",
        title: "Follow the top lead",
        summary: "what looks worth testing by hand, ranked, with the command to test it",
        steps: &[
            step(
                "Leads come from the endpoints seen: browse through the proxy, then read the site map",
                "teapot sitemap show app.example.test",
            ),
            step(
                "The leads, best first, once the lead rules have run on what you browsed; the Next line is the top lead's follow-up command: run it as printed",
                "teapot leads list --wait",
            ),
            step(
                "See whether endpoint capacity caused evictions or drops",
                "teapot leads status",
            ),
            step(
                "Read one: where, why it ranks, the flows it was raised on",
                "teapot leads show 1",
            ),
            step(
                "Not worth a look: hide it, or its rule on this endpoint, or its rule everywhere",
                "teapot leads dismiss 2 --scope endpoint --reason \"static page\"",
            ),
            step(
                "Worth keeping: promote it to a finding with your note",
                "teapot leads promote 1 --note \"reflects in an attribute\"",
            ),
            step("The finding it became", "teapot findings list"),
        ],
    },
    Topic {
        name: "fuzz",
        title: "Fuzz a parameter",
        summary: "send payload lists at one or more positions and sort what came back",
        steps: &[
            step(
                "Pick the parameter: every one seen, where it appears",
                "teapot params list --host app.example.test",
            ),
            step(
                "Count the requests before sending any (the pass's units left beside it)",
                "teapot fuzz start 412 --at query:id --payloads range:1-100 --dry-run",
            ),
            step(
                "Run it and mark the answers that matter; the run is over when --wait returns",
                "teapot fuzz start 412 --at query:id --payloads range:1-100 --match status:200 --wait",
            ),
            step(
                "Read how the run ended: requests sent, rows, matches (a run still going shows its progress)",
                "teapot fuzz status",
            ),
            step(
                "Read the answers that differ most from the baseline first",
                "teapot fuzz results --sort similarity",
            ),
            step(
                "Stop a run that goes on too long (one that has already ended says how it ended and exits 0; exit 1 only when no run ever ran)",
                "teapot fuzz stop",
            ),
            step(
                "Look for paths the site does not link: count the names under a directory first",
                "teapot fuzz start http://app.example.test/app/ --preset content --dry-run",
            ),
            step(
                "Run it: a row is found only if it differs from what a made-up name gets",
                "teapot fuzz start http://app.example.test/app/ --preset content --wait",
            ),
            step("Read the paths found", "teapot fuzz results --matched"),
            step(
                "A field behind a token: run a recorded macro's earlier steps first, so every request carries fresh tokens (count it first)",
                "teapot fuzz start --macro checkout --step 4 --at json:qty --payloads range:1-3 --methods all --macro-each request --session alice --dry-run",
            ),
        ],
    },
    Topic {
        name: "checks",
        title: "Write and run your own check",
        summary: "the bundled checks, a passive or active check of your own, and lead rules",
        steps: &[
            step(
                "Checks are scripts: see what is loaded",
                "teapot scripts list",
            ),
            // bn-2324: checks list|show.
            step(
                "Every check, where it comes from, and which one runs when two share an id",
                "teapot checks list",
            ),
            step(
                "The active checks as JSON",
                "teapot checks list --kind active --json",
            ),
            step(
                "One check in full: what it reports, its file and line, what it replaced",
                "teapot checks show xss.reflected",
            ),
            step(
                "A bundled check that only reads: a missing-file control, then plain, encoded and absolute path forms, confirmed by what the file looks like",
                "teapot checks show traversal.file",
            ),
            // bn-dev6: scripts new passive-check|active-check|lead.
            step(
                "Start a passive check from a commented template (it reads flows and never sends; `active-check` and `lead` make the other two kinds)",
                "teapot scripts new passive-check my-passive-check",
            ),
            step(
                "Find mistakes without running anything: unknown names, a send in a passive check, a send in an active check that does not go through ctx:send or ctx:timing (at run time it is refused with `not-in-check`)",
                "teapot scripts check my-passive-check",
            ),
            // bn-2kig: scripts list --json and scripts check counts.
            step(
                "The hooks, checks and lead rules of each script as JSON (each hook has its event, filter and line)",
                "teapot scripts list --json",
            ),
            step(
                "The error and warning counts of a script check, as JSON",
                "teapot scripts check --json",
            ),
        ],
    },
    Topic {
        name: "agents",
        title: "How an agent should drive teapot",
        summary: "the output contract, exit codes and how to find any command's shape",
        steps: &[
            step("List the topics", "teapot guide"),
            step("Every command with its effect", "teapot schema"),
            step(
                "The arguments, result and error shapes of one command",
                "teapot schema flows show --json",
            ),
            step(
                "Add --json for the envelope {\"<key>\": ..., \"advice\": [...]} on stdout",
                "teapot flows list --json",
            ),
            step(
                "Errors are {\"error\": {...}} on stderr with a `fix` command; the exit code says which kind",
                "teapot flows show nonexistent --json",
            ),
            step(
                "Captured data is escaped in text output; --raw turns that off",
                "teapot flows show 412 --raw",
            ),
            step(
                "Anything that changes state can be previewed",
                "teapot config set proxy.port 9090 --dry-run",
            ),
            // bn-1nb: clients (provisional).
            step(
                "Act on what a person selected in the TUI (@sel; name the TUI when several are attached)",
                "teapot clients list",
            ),
            step(
                "@sel of one TUI: the reply states the flow ID it resolved to",
                "teapot flows show @sel --client tui-1",
            ),
            step(
                "A TUI holds this open to be attached (it gives the client ID)",
                "teapot clients attach --json",
            ),
            step(
                "And publishes its selection with",
                "teapot clients select tui-1 --flow 12",
            ),
        ],
    },
    // M6.5 (notes/m6-5-layout.md): one topic under its owner’s slot.
    // bn-3907: `api`.
    Topic {
        name: "api",
        title: "Compare an API description with what the flows show",
        summary: "import a description, see what the flows show that it does not document, and what it documents that no flow reached",
        steps: &[
            step(
                "Import the API description you were given (OpenAPI, Swagger, Postman or a saved GraphQL schema)",
                "teapot api import ./openapi.yaml",
            ),
            // bn-3907: api diff.
            step(
                "Join its operations with the captured flows' by method, origin and path: observed-only operations and parameters (shadow API) become leads, documented-only ones are what no flow has reached yet",
                "teapot api diff app.example.test",
            ),
            step(
                "The undocumented endpoints and parameters, as leads",
                "teapot leads list --rule api.undocumented-endpoint",
            ),
        ],
    },
    // bn-1m2s: `discover`.
    // bn-1645: `tokens` (later token bones add steps to it).
    Topic {
        name: "tokens",
        title: "Decode, edit, sign, crack and attack a JWT from a flow or from text",
        summary: "read a token's header and claims, unverified, pick one when a flow holds several, change it, sign it with your own key, look for its HMAC secret in your word list and send the known forgeries to see which the endpoint accepts",
        steps: &[
            step(
                "Decode a token you have (or `-` for standard input, @FILE for a file). Nothing is verified: the output says UNVERIFIED, and the signature is shown only as its size",
                "teapot token decode eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJl",
            ),
            step(
                "Decode the token a stored flow carries. Tokens are numbered from 1: request headers (Authorization, each cookie, a header that is a token), request path and query, request body, response headers (Set-Cookie), response body",
                "teapot token decode --from @last",
            ),
            step(
                "Several different tokens in one flow, or a flow whose every token could not be checked (a body past 1 MiB or cut when captured, a flow still open): the call fails and lists them by number and place, never by their text. Pick one. A token behind base64 or JSON escapes is numbered after every other, at `<place>, encoded`, so a number an older teapot gave names the same token. A flow with more than 32 tokens is refused whole, with or without --occurrence: no other token's text could be withheld safely",
                "teapot token decode --from @last --occurrence 2 --json",
            ),
            // bn-2znx: token edit|sign steps.
            step(
                "Change a claim (a JSON Pointer and a JSON value, so a string is quoted). The result is UNVERIFIED and unsigned: it keeps the old signature, which no longer matches",
                "teapot token edit --from @last --set '/role=\"admin\"'",
            ),
            step(
                "Sign it with a key you have, an HMAC secret or a PEM private key in a file. SIGNED WITH YOUR KEY proves nothing about what the server accepts; --output writes the token to a file, mode 0600",
                "teapot token sign --from @last --set '/role=\"admin\"' --key @secret.txt --json",
            ),
            // bn-1r3d: token crack step.
            step(
                "Look for an HS256, HS384 or HS512 token's secret in a word list of your own, offline. No word tried is printed; when one signs the token the output gives its line, and --show-secret prints it",
                "teapot token crack --from @last --wordlist words.txt --json",
            ),
            // bn-1hvi: token attack step.
            step(
                "Send the known forgeries (alg none, the signature removed, kid injection; key confusion with the server's public key, an expired exp with its key, jwk, jku and x5u with your own key) in place of the flow's token. Give an oracle; --plan lists the cases and the sends. The token as recorded must be accepted and a non-token refused first; a changed signature accepted too is one finding (signature-not-verified), and anything else sends nothing more",
                "teapot token attack @last --accept-status 200 --plan",
            ),
            // bn-2r2w: token --apply step.
            step(
                "Send the edited or signed token once, in place of the flow's token, to that flow's own endpoint. --plan names the destination, the token's place and the changed fields and sends nothing; nothing is sent without --yes. The answer's status is shown, not judged: blocked exits 4 and inconclusive 3. A token that this or token attack used is masked in every flow stored after it, until the engine stops (token-masked): give the token's text instead, or take it from a flow stored before",
                "teapot token sign --apply @last --set '/role=\"admin\"' --key @secret.txt --plan --json",
            ),
        ],
    },
    // bn-3ba1: `baselines`.
    // bn-i3c1 started it with the commands that exist; bn-3ba1 owns it and
    // adds `scan start --baseline --fail-on new`, bn-3rkk `baselines diff`.
    // m6_5_baselines.rs runs steps 2 to 10 against the testbed.
    Topic {
        name: "baselines",
        title: "Save a scan as a CI baseline and gate CI on it",
        summary: "save a finished scan as a named, redacted baseline, carry it to CI as a file, and fail the build on anything new or unjudged",
        steps: &[
            step(
                "Scan and wait: the JSON names the scan's job",
                "teapot scan start --wait --yes --json",
            ),
            step(
                "Save that finished scan as the baseline `main`: its run, the endpoints and points it evaluated, and its findings by fingerprint",
                "teapot baselines save main --job 7",
            ),
            step(
                "Write it to a file to commit beside your tests (redacted, mode 0600, the same bytes for the same baseline)",
                "teapot baselines export main --output baseline.json",
            ),
            step(
                "In CI, read the committed file into the project (a file of another format version, changed or too large is refused whole)",
                "teapot baselines import ./baseline.json --replace",
            ),
            step("The baselines the project has", "teapot baselines list"),
            step(
                "What one holds: how its scan ended, its checks, endpoints and findings",
                "teapot baselines show main",
            ),
            // bn-3rkk: baselines diff.
            step(
                "Save this run's finished scan as `ci`",
                "teapot baselines save ci --job 7",
            ),
            step(
                "Compare them: what is new, gone, unchanged, and unevaluated (with why); a finding is gone only where `ci` evaluated it comparably",
                "teapot baselines diff main ci",
            ),
            // bn-3ba1: the CI gate.
            step(
                "The CI gate: scan, wait, and judge the run against `main` as the diff does. Exit 0 only when it completed, is comparable with `main`, re-evaluated every finding `main` holds, left no work item (a check at an endpoint and insertion point of the scan's plan) without a recorded outcome, and found nothing new; else 3, with every cause in `scan.baseline.reason` and one gate-failed entry each, in this order: new-findings, incomplete, incomparable (why it is incomplete is in `scan.baseline.incomplete`). An unknown or damaged baseline is exit 1 before anything is sent",
                "teapot scan start --wait --baseline main --fail-on new --yes",
            ),
            step(
                "Let up to N work items stay unevaluated (an errored check, one the scan never reached, one `main` holds that this run did not plan) and still pass; it never passes a finding of `main` left unevaluated, a new finding, a run that did not complete or one that is not comparable",
                "teapot scan start --wait --baseline main --fail-on new --allow-unevaluated 5 --yes",
            ),
        ],
    },
    // bn-1n7m: `remote`.
    Topic {
        name: "remote",
        title: "Use an engine on another host over SSH",
        summary: "run commands and the TUI here against the engine on a jump box, through ssh",
        steps: &[
            step(
                "On the jump box (ssh user@jumpbox), start its engine in the background: --remote attaches to a running engine and never starts one",
                "teapot proxy start --detach",
            ),
            step(
                "From here: the remote engine's status, with the destination, its project ID, engine instance and build. teapot runs ssh -T -- user@jumpbox teapot engine pipe --project /srv/shop; your ssh config, keys and known hosts apply, and SSH asks for any password itself",
                "teapot --remote user@jumpbox --project /srv/shop proxy status",
            ),
            step(
                "--project names the directory on the jump box: absolute, with letters, digits, blanks and / . _ - + @ % , : = only. The destination uses letters, digits and . _ - @ : [ ] % only; put a port or other options under a Host alias in ~/.ssh/config. Without it the remote teapot finds the project from the login directory, as there",
                "teapot --remote user@jumpbox --project /srv/shop flows list",
            ),
            step(
                "Every command runs on the remote engine. A file argument the engine reads (--output, --body @FILE, --set ...=@FILE) names a file there and must be absolute; standard input (-) and the inputs teapot reads itself (flows replay --request, intercept queue resume --request and --response, sessions and token @FILE values) are read here",
                "teapot --remote user@jumpbox --project /srv/shop findings export --output /srv/shop/report.md",
            ),
            step(
                "teapot --remote user@jumpbox --project /srv/shop with no command opens the TUI on that engine. It logs in once: every connection of the TUI goes through that one ssh login, and if it ends the TUI says so rather than log in again. It keeps at most 8 sessions open on that login, within sshd's default MaxSessions (10); if sshd refuses one, the TUI says so and opens no more. Quitting leaves the engine running. Both sides must speak the same control protocol: a mismatch names both builds, and the fix is to install matching versions",
                "teapot --remote user@jumpbox --project /srv/shop proxy status --json",
            ),
        ],
    },
    // bn-2id7: `phone`.
    Topic {
        name: "phone",
        title: "Set up a phone or another device",
        summary: "get teapot's CA onto a phone by a QR code, then point its proxy at teapot",
        steps: &[
            step(
                "Start the proxy on this machine's LAN address, the one the phone reaches (`ip -br addr` lists them)",
                "teapot proxy start --detach --listen 192.168.1.20:8080",
            ),
            step(
                "Open the setup listener on the same address, for a few minutes. It serves only the setup page and the public CA certificate, under a random path. You confirm the address; without a terminal add --yes",
                "teapot proxy setup --address 192.168.1.20 --minutes 5",
            ),
            step(
                "Show its URL as a QR code and scan it with the phone's camera. In colour it is black on white and scans on any terminal; without colour add --invert on a light background. With no setup listener open it fails (setup-not-running)",
                "teapot proxy qr",
            ),
            step(
                "The page shows the SHA-256 fingerprint of the certificate and the proxy address. Check the fingerprint against this machine before you trust the certificate",
                "teapot ca show",
            ),
            step(
                "Android: download teapot-ca.crt, then Settings, Security, Encryption & credentials, Install a certificate, CA certificate. Set the proxy in the Wi-Fi network's settings (Advanced, Proxy, Manual). Most apps ignore user certificates; browsers that use them still work. This prints the proxy address to type in",
                "teapot proxy qr --fields proxy",
            ),
            step(
                "iOS: download the profile and install it in Settings, then switch it on in Settings, General, About, Certificate Trust Settings. Set the proxy in Settings, Wi-Fi, the network, Configure Proxy, Manual, with the same proxy address",
                "teapot proxy qr --fields proxy",
            ),
            step(
                "A desktop: install teapot-ca.pem in the browser or the system store (this machine prints the steps), then set the HTTP and HTTPS proxy to the proxy address",
                "teapot ca install",
            ),
            step(
                "Close the setup listener once the device has the certificate. It also closes by itself at its expiry and with the engine",
                "teapot proxy setup --stop",
            ),
            step(
                "Under enforcement (playpen, --enforce) proxy setup and proxy qr are refused (setup-enforced, exit 4) whatever the address: the sandbox admits no inbound connection. Copy the certificate to the device another way",
                "teapot ca export ./teapot-ca.pem",
            ),
            step(
                "When the test is over, remove the root from the device (compare the fingerprint first) and from this machine",
                "teapot ca removal",
            ),
        ],
    },
    // M7 (plan 9.12): bn-a4rr: `oob`.
    Topic {
        name: "oob",
        title: "Catch blind callbacks with an out-of-band server",
        summary: "mint a label on your own interaction server, put its URL in a payload, and copy what calls it into the project",
        steps: &[
            step(
                "On a host you control, outside the target's network: `teapot oob client add verifier` prints a client secret once and the pin; `teapot oob serve --http 0.0.0.0:80 --api 0.0.0.0:8443` serves. There is no default public server. Here, store the secret as a session secret that may go only to the API",
                "teapot sessions create oob --origin https://oob.example.test:8443 --secret client=@client.secret",
            ),
            step(
                "Name the server, its pin (from serve or client add) and the session secret. These apply when the engine starts; the secret itself never goes in config",
                "teapot config set oob.server https://oob.example.test:8443",
            ),
            step(
                "The pin is the API certificate's sha256: fingerprint; there is no other trust",
                "teapot config set oob.pin sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            ),
            step(
                "oob.client is SESSION.NAME: the session secret that holds the client secret",
                "teapot config set oob.client oob.client",
            ),
            step(
                "Check each part: resolve, the pass, connect, the pin, the client secret and the interaction listener. Each failed check has its fix. The pass must list the API's address and port, as for any host the engine reaches",
                "teapot oob status",
            ),
            step(
                "Mint a label for one probe and put its callback URL in the payload. --job, --check, --flow and --point record what it is for",
                "teapot oob mint --purpose ssrf --flow @last --json",
            ),
            step(
                "Copy this project's interactions into the project. Run it again at any time: an interaction is copied once, and only one of this project's labels is kept, even when another project shares the client",
                "teapot oob poll --json",
            ),
            step(
                "Show one interaction: when it came, from where, the request line and its SHA-256",
                "teapot oob show 01JFZ8K3W4XQ0B6V9T2N5R7M1C",
            ),
            step(
                "Write its exact bytes to a private file; their SHA-256 is the one the server recorded",
                "teapot oob export 01JFZ8K3W4XQ0B6V9T2N5R7M1C --output request.bin",
            ),
        ],
    },
    // bn-2c0uw: templates list; bn-1cegq writes the whole recipe once they run.
    Topic {
        name: "templates",
        title: "Nuclei templates: what of a collection teapot supports",
        summary: "list the templates of your own checkout, and why teapot does not support the others",
        steps: &[
            step(
                "Count what teapot supports of your checkout, and why it does not support the rest (it only lists them: no template can be run yet)",
                "teapot templates list ./nuclei-templates",
            ),
            step(
                "Read which ones those are, with what exactly is not supported in each",
                "teapot templates list ./nuclei-templates --unsupported",
            ),
        ],
    },
    // M6 (notes/m6-layout.md): one topic under its owner’s slot.
    // bn-2ytv: `http2`.
    Topic {
        name: "http2",
        title: "Identify HTTP/2 flows and streams",
        summary: "filter recorded traffic by protocol, inspect stream IDs, and export HAR",
        steps: &[
            step(
                "List HTTP/2 flows with their protocol label",
                "teapot flows list proto:h2 --fields id,proto,host,path",
            ),
            step(
                "Use proto:h1 for HTTP/1.0 and HTTP/1.1, or proto:ws for recorded WebSocket upgrades",
                "teapot flows list 'proto:h1 or proto:ws' --json",
            ),
            step(
                "Read http_version and h2_stream when known. For relayed traffic these describe the client leg",
                "teapot flows show @last --part headers --json",
            ),
            step(
                "Export a redacted HAR with the HTTP version of the exported messages",
                "teapot flows export proto:h2 --as har",
            ),
        ],
    },
    // bn-2je8: `websocket`.
    Topic {
        name: "websocket",
        title: "Inspect, intercept and inject WebSocket messages",
        summary: "read captured messages, pause and decide live messages, and safely inject into an existing connection",
        steps: &[
            step(
                "Start a local listener. For a private origin CA, set SSL_CERT_FILE to its PEM before starting the engine",
                "teapot proxy start --detach --listen 127.0.0.1:8080 --json",
            ),
            step(
                "Read the SOCKS5 listener address from the running engine; use its actual port if you chose a different one",
                "teapot proxy status --json",
            ),
            step(
                "For a WSS client such as websocat (installed separately), name the SOCKS5 listener explicitly and type a message. teapot run supplies its interception CA to the child; the WSS target must be approved by the pass and in scope",
                "teapot run -- websocat -1 --socks5 127.0.0.1:8080 wss://app.example.test/ws",
            ),
            step(
                "Find captured WebSocket flows",
                "teapot flows list is:websocket",
            ),
            step(
                "List one flow's message history without payloads",
                "teapot flows ws list @last",
            ),
            step(
                "Read one explicitly selected payload safely",
                "teapot flows ws show @last 0 --json",
            ),
            step(
                "Add a text-message pause rule",
                "teapot intercept ws rules add - --direction client-to-server --opcode text --name commands",
            ),
            step(
                "Review the WebSocket rules",
                "teapot intercept ws rules list",
            ),
            step(
                "See paused messages without exposing payloads",
                "teapot intercept ws queue list",
            ),
            step(
                "Inspect one paused payload",
                "teapot intercept ws queue show 1 --json",
            ),
            step("Forward it unchanged", "teapot intercept ws forward 1"),
            step("Or drop a paused message", "teapot intercept ws drop 1"),
            step(
                "Or replace its payload and forward it",
                "teapot intercept ws edit 1 --text replacement",
            ),
            step(
                "Remove the rule when finished",
                "teapot intercept ws rules remove commands",
            ),
            step(
                "Validate a server-bound injection without sending",
                "teapot flows ws send @last --text ping --to server --dry-run",
            ),
            step(
                "Send after review; server-bound injection is level 2",
                "teapot flows ws send @last --text ping --to server --yes",
            ),
        ],
    },
    // bn-lc16: `socks`.
    Topic {
        name: "socks",
        title: "Run a tool through the SOCKS5 listener",
        summary: "SOCKS5 CONNECT with proxy-side name resolution",
        steps: &[
            step(
                "Start the regular listener. It defaults to loopback and accepts SOCKS5 CONNECT without authentication alongside HTTP",
                "teapot proxy start --detach",
            ),
            step(
                "Read proxy.engine.socks5 for the exact socks5h:// URL. The pass and pass.relay control admission of unchanged relayed SOCKS traffic; scope applies to originated or edited traffic",
                "teapot proxy status --json",
            ),
            step(
                "Replace https://example.com with a URL permitted by your pass and relay policy. Remove curl's HTTP and HTTPS proxy variables so this child uses ALL_PROXY. The h in socks5h asks teapot to resolve the name",
                "teapot run -- env -u http_proxy -u HTTP_PROXY -u https_proxy -u HTTPS_PROXY curl https://example.com",
            ),
            step(
                "Find the recorded traffic using the hostname of your chosen URL",
                "teapot flows list host:example.com --json",
            ),
            step(
                "Check listener availability and whether the unauthenticated listener is exposed on a non-loopback address",
                "teapot doctor --json",
            ),
            step(
                "Use the HTTP proxy only for one command against the same URL",
                "teapot run --no-socks -- curl https://example.com",
            ),
            step(
                "Disable SOCKS5 detection in regular mode on the next start. Explicit socks5 mode serves SOCKS5 only",
                "teapot config set proxy.socks false",
            ),
        ],
    },
    // bn-yzb1: `bot-protection`.
    Topic {
        name: "bot-protection",
        title: "Diagnose bot protection without widening the test",
        summary: "preflight one scoped target, then choose a job solver, impersonation, manual clearance, or an owner allowlist",
        steps: &[
            step(
                "Preview the defensive preflight. It reports one native GET and sends or spends nothing",
                "teapot doctor --target https://app.example.test/ --dry-run --json",
            ),
            step(
                "If scope refuses it, review the named host and add only that authorized target",
                "teapot scope add app.example.test",
            ),
            step(
                "Send the one native GET through the pass and classify any challenge. There are no redirects, retries, active payloads, or automatic solves",
                "teapot doctor --target https://app.example.test/ --json",
            ),
            step(
                "Only against an isolated hostname whose complete resolver answer is loopback, explicitly compare the optional browser-profile backend. Teapot resolves once, refuses mixed, non-loopback, incomplete or over-cap answers, pins one loopback address, and retains the hostname for TLS. It also refuses upstream-proxy mode because that would dial the proxy instead of the proved loopback address",
                "teapot doctor --target https://localhost:8443/app/challenge/fingerprint --fingerprint-trial --json",
            ),
            step(
                "The target diagnostic has one absolute deadline across resolution and all backend attempts, and closes a response body after 64 KiB. A later backend failure keeps earlier request evidence and says to inspect it before retrying",
                "teapot flows list tag:doctor-target --json",
            ),
            step(
                "An IP literal can run only the native preflight; its result explains that the optional comparison needs a hostname pinned only to loopback",
                "teapot doctor --target https://127.0.0.1:8443/app/challenge/fingerprint --fingerprint-trial --json",
            ),
            step(
                "The diagnostic never solves. Scan, fuzz, and HTTP crawl jobs permit one contained browser solve per host and one retry by default when Chromium is available; [challenge] solve = true is the default. Use --no-solve on those commands or set [challenge] solve = false to disable them. When the solve fails (it times out, the browser fails, or the retry is still challenged), the job starts no other solve for that host and skips its later work; a scan lists each challenged host it did not clear, with the reason, in challenged_not_cleared. Macro replay is opt-in with teapot flows replay --macro NAME --step N --solve; --headed shows that solve browser for operator interaction and is paired with --solve. Plain flow replay does not solve. Only supported JavaScript clearance challenges are in scope: image CAPTCHAs are not solved and success is not guaranteed. Obtain authorized clearance manually when needed; the target owner must allowlist the test source if challenges still block the work",
                "teapot browser https://app.example.test/",
            ),
            // bn-nfl4: the stored clearances and their recorded ALPN offer.
            step(
                "See each clearance the browser earned and the ALPN offer recorded with it: h2,http/1.1 or http/1.1, which every send that carries it makes, or unrecorded for one stored before teapot recorded the offer (it is never sent)",
                "teapot clearances list",
            ),
            step(
                "Inspect one exact host's clearance; drop it with teapot clearances drop when the host should challenge again",
                "teapot clearances show app.example.test",
            ),
            // bn-2fg4: one host's backend, without replacing the map.
            step(
                "Present a browser fingerprint for one host that stayed on native after a challenge. This sets that host's entry only; other hosts keep their backends. Restart the engine to apply it. It is refused while teapot uses an upstream proxy, which that backend cannot send through",
                "teapot upstream backend set app.example.test impersonate",
            ),
            step(
                "See which hosts have a backend entry",
                "teapot upstream backend list",
            ),
            step(
                "Return one host to native, again with a restart",
                "teapot upstream backend unset app.example.test",
            ),
            // bn-2zg9: recover from a host-wide runtime override.
            step(
                "With [challenge] auto-impersonate on, a challenge switches its host to impersonate on every port until the engine stops, and a later send to it that the backend cannot make unchanged (a raw send, a race, a body past the buffer limit) is refused before anything is sent. See each switched host and what switched it",
                "teapot upstream override list",
            ),
            step(
                "Return one switched host to native on every port, now and without a restart; other hosts keep theirs. Automatic switching then stays off for it until the engine stops, and the refused request is not sent again: send it again after",
                "teapot upstream override clear app.example.test",
            ),
            step(
                "Inspect the recorded challenge evidence. Active scan payloads can still be blocked after a successful preflight; the target owner must allowlist the authorized test source when that happens",
                "teapot flows list tag:challenge --json",
            ),
        ],
    },
    // bn-1mdq: `demo`.
];

/// The topic named `name`.
#[must_use]
pub fn topic(name: &str) -> Option<&'static Topic> {
    let name = match name {
        "discovery" | "params" => "sitemap",
        name => name,
    };
    TOPICS.iter().find(|t| t.name == name)
}

/// The registered command a command line runs: the one with the most words
/// that start the line's words (`teapot flows list host:x` runs `flows.list`;
/// `teapot proxy capture resume` runs `proxy.capture.resume`).
///
/// Global flags before the command, and their values, are skipped
/// (`teapot --remote me@jump proxy status` runs `proxy.status`; bn-1n7m).
#[must_use]
pub fn command_of<'a>(infos: &'a [CommandInfo], line: &str) -> Option<&'a CommandInfo> {
    let all: Vec<&str> = line.strip_prefix("teapot ")?.split_whitespace().collect();
    let mut words = all.as_slice();
    while let Some(first) = words.first() {
        let Some(long) = first.strip_prefix("--") else {
            break;
        };
        let (name, inline) = long
            .split_once('=')
            .map_or((long, false), |(n, _)| (n, true));
        let Some(flag) = crate::registry::argv::global_flag(name) else {
            break;
        };
        let skip = if flag.takes_value && !inline { 2 } else { 1 };
        words = words.get(skip..)?;
    }
    infos
        .iter()
        .filter(|info| {
            let name: Vec<&str> = info.name().split('.').collect();
            words.len() >= name.len() && words[..name.len()] == name[..]
        })
        .max_by_key(|info| info.name().len())
}

/// The words of a help or recipe command line, as a shell would split it.
///
/// Single and double quotes group, a backslash escapes the next character
/// outside single quotes. The examples are written for a shell, so tests that
/// run them split them with this.
#[must_use]
pub fn split_command_line(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut started = false;
    let mut quote: Option<char> = None;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some('\''), c) => word.push(c),
            (_, '\\') => {
                if let Some(next) = chars.next() {
                    word.push(next);
                }
            }
            (None, '\'' | '"') => {
                quote = Some(c);
                started = true;
            }
            (None, c) if c.is_whitespace() => {
                if started || !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            (_, c) => word.push(c),
        }
    }
    if started || !word.is_empty() {
        words.push(word);
    }
    words
}

/// Arguments of `teapot guide`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct GuideArgs {
    /// The topic. Without it, the topics are listed.
    #[serde(default)]
    pub topic: Option<String>,
}

/// One topic in the list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct TopicBrief {
    /// The name `teapot guide <name>` takes.
    pub topic: String,
    /// One line: what it gets done.
    pub summary: String,
    /// The command to read it.
    pub command: crate::registry::CommandLine,
}

/// One step, as data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct StepOut {
    /// What the step does and when to take it.
    pub comment: String,
    /// The command line.
    pub command: crate::registry::CommandLine,
}

/// One recipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct TopicDetail {
    /// The name.
    pub topic: String,
    /// Title.
    pub title: String,
    /// One line: what it gets done.
    pub summary: String,
    /// The steps, in order.
    pub steps: Vec<StepOut>,
    /// The commands the steps run, as typed (`flows list`), without repeats.
    pub commands: Vec<String>,
    /// The recipe as text: what text output prints, ready to read.
    pub content: String,
    /// For `lua-api` only: the Lua API reference as data, one row per field
    /// of `t` and of flow objects (empty for every other topic).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reference: Vec<ApiRow>,
}

/// One field of the Lua API, as data (`teapot guide lua-api --json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ApiRow {
    /// The name as a script writes it (`t.http.send`, `flow:tag`).
    pub name: String,
    /// Where it works: `both`, `check` (a command or job; it raises in a
    /// hook), `hook` (hooks only) or `later` (a later version raises).
    pub works_in: String,
    /// When `works_in` is `later`, the milestone that brings it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub available_in: Option<String>,
    /// How it is called.
    pub signature: String,
    /// What it does.
    pub summary: String,
}

/// The topic that prints the Lua API reference.
pub const LUA_API: &str = "lua-api";

fn api_rows() -> Vec<ApiRow> {
    use teapot_lua::api::reference::{Availability, REFERENCE};
    REFERENCE
        .iter()
        .map(|e| {
            let (works_in, available_in) = match e.availability {
                Availability::Both => ("both", None),
                Availability::CheckOnly => ("check", None),
                Availability::HookOnly => ("hook", None),
                Availability::Later(m) => ("later", Some(m.to_owned())),
            };
            ApiRow {
                name: e.name.to_owned(),
                works_in: works_in.to_owned(),
                available_in,
                signature: e.signature.to_owned(),
                summary: e.summary.to_owned(),
            }
        })
        .collect()
}

fn render_api(rows: &[ApiRow]) -> String {
    let mut out = String::from(
        "\nThe API: every field of `t` (= require(\"teapot\")) and of flow objects. \
         `both` works in hooks and commands; `check` only inside a command or job (in a hook it raises); \
         `hook` only in hooks; `later` raises \"not available\" until that milestone.\n",
    );
    for row in rows {
        let works = row
            .available_in
            .as_deref()
            .map_or_else(|| row.works_in.clone(), |m| format!("{} {m}", row.works_in));
        let _ = write!(
            out,
            "\n{}  [{works}]\n  {}\n  {}\n",
            row.name, row.signature, row.summary
        );
    }
    out
}

/// The topic that also prints the bundled payload lists.
pub const FUZZ: &str = "fuzz";

/// The payload sources and the bundled lists with their sizes, as the text
/// `teapot guide fuzz` ends with (bn-3ihl). Built from the lists
/// themselves (`teapot_core::fuzz::payloads`), so it cannot drift.
#[must_use]
pub fn render_payload_sources() -> String {
    use teapot_core::fuzz::payloads::{MAX_PAYLOADS, bundled_lists};
    let mut out = format!(
        "\nPayload sources (--payloads): a file path (one payload per line), range:A-B[:step], \
         list:<name> or cmd:<name> (a Lua command that returns a list of values and must not send: a send is refused with not-in-payload). At most {MAX_PAYLOADS} \
         payloads are used from any source; the plan says when that cut something.\n\n\
         Bundled lists (--payloads list:<name>):\n"
    );
    for l in bundled_lists() {
        let purpose = l.purpose();
        let purpose = purpose.strip_prefix(l.name).unwrap_or(purpose);
        let purpose = purpose.trim_start_matches(':').trim();
        let _ = writeln!(out, "  {:<14}{:>4} payloads  {purpose}", l.name, l.len());
    }
    out
}

/// What `teapot guide` prints: the topics, or one recipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(untagged)]
pub enum GuideOutput {
    /// Without a topic.
    Topics(Vec<TopicBrief>),
    /// With a topic.
    One(Box<TopicDetail>),
}

/// `teapot guide [topic]`.
#[derive(Debug)]
pub struct Guide;

impl Command for Guide {
    type Args = GuideArgs;
    type Output = GuideOutput;
    const SPEC: CommandSpec =
        CommandSpec::new("guide", "Walk through a task, command by command", "guide")
            .about(
                "Without a topic, lists the task recipes. With one, prints its steps: each is a \
             command line that works as written, with a comment on when to take it. Every \
             command teapot has is in some recipe. Read-only; reads no project and works \
             with no engine running.",
            )
            .args(&[ArgHint::positional("topic").value_name("TOPIC")])
            .columns(&["topic", "summary"])
            .document("content")
            .examples(&[
                Example::new("The topics", "teapot guide"),
                Example::new("Capture traffic", "teapot guide capture"),
                Example::new("A recipe as data", "teapot guide inspect --json"),
            ])
            .workflow(&[
                Example::new("Pick a topic", "teapot guide"),
                Example::new("Read it", "teapot guide capture"),
                Example::new(
                    "Run its steps, then look up one command's shape",
                    "teapot schema flows list",
                ),
            ]);
}

fn render(topic: &Topic) -> String {
    let mut out = format!("{}\n", topic.title);
    for (n, s) in topic.steps.iter().enumerate() {
        let _ = write!(out, "\n{}. {}\n   {}\n", n + 1, s.comment, s.command);
    }
    out
}

/// Answers `teapot guide` for `infos`, the public commands.
///
/// # Errors
///
/// Exit 1 `unknown-topic` when no topic has that name.
pub fn answer(infos: &[CommandInfo], name: Option<&str>) -> Result<GuideOutput, CommandError> {
    let Some(name) = name else {
        return Ok(GuideOutput::Topics(
            TOPICS
                .iter()
                .map(|t| TopicBrief {
                    topic: t.name.to_owned(),
                    summary: t.summary.to_owned(),
                    command: crate::registry::CommandLine::with_classed(
                        "teapot guide {}",
                        &[(crate::registry::ArgClass::Kept, &t.name)],
                    ),
                })
                .collect(),
        ));
    };
    let Some(t) = topic(name) else {
        let names: Vec<&str> = TOPICS.iter().map(|t| t.name).collect();
        return Err(CommandError::usage(
            "unknown-topic",
            format!("no topic named {name}; the topics are {}", names.join(", ")),
        )
        .with_fix("teapot guide"));
    };
    let mut commands: Vec<String> = Vec::new();
    for s in t.steps {
        if let Some(info) = command_of(infos, s.command) {
            let typed = info.name().replace('.', " ");
            if !commands.contains(&typed) {
                commands.push(typed);
            }
        }
    }
    let mut content = render(t);
    if t.name == FUZZ {
        content.push_str(&render_payload_sources());
    }
    let reference = if t.name == LUA_API {
        let rows = api_rows();
        content.push_str(&render_api(&rows));
        rows
    } else {
        Vec::new()
    };
    Ok(GuideOutput::One(Box::new(TopicDetail {
        topic: t.name.to_owned(),
        title: t.title.to_owned(),
        summary: t.summary.to_owned(),
        steps: t
            .steps
            .iter()
            .map(|s| StepOut {
                comment: s.comment.to_owned(),
                command: crate::registry::CommandLine::fixed(s.command),
            })
            .collect(),
        commands,
        content,
        reference,
    })))
}

impl<C: Sync> Handler<C> for Guide {
    fn run(
        _ctx: &C,
        args: GuideArgs,
    ) -> impl Future<Output = Result<Reply<GuideOutput>, CommandError>> + Send {
        ready(
            all()
                .map_err(|e| CommandError::system(reason::INTERNAL, e.to_string()))
                .and_then(|infos| answer(&infos, args.topic.as_deref()))
                .map(|out| {
                    let next = match &out {
                        GuideOutput::Topics(list) => list.first().map(|t| t.command.clone()),
                        GuideOutput::One(_) => None,
                    };
                    let reply = Reply::new(out);
                    match next {
                        Some(command) => reply.next(command),
                        None => reply,
                    }
                }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_like_a_shell() {
        assert_eq!(
            split_command_line(r#"teapot flows list --filter 'a b' "c d" e\ f ''"#),
            [
                "teapot", "flows", "list", "--filter", "a b", "c d", "e f", ""
            ]
        );
    }

    /// bn-3ihl: `teapot guide fuzz` lists every bundled payload list with its
    /// size, and the guide, the directory and the README stay in step.
    #[test]
    #[allow(clippy::unwrap_used, reason = "tests")]
    fn the_fuzz_guide_lists_the_bundled_payload_lists_with_their_sizes() {
        let Ok(GuideOutput::One(detail)) = answer(&[], Some("fuzz")) else {
            panic!("no fuzz topic");
        };
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../teapot-core/payloads");
        let mut on_disk: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        on_disk.sort();
        let mut want: Vec<String> = teapot_core::fuzz::payloads::bundled_lists()
            .iter()
            .map(|l| format!("{}.txt", l.name))
            .collect();
        want.push("README.md".to_owned());
        want.sort();
        assert_eq!(
            on_disk, want,
            "a list is missing from the catalog or the directory"
        );
        for l in teapot_core::fuzz::payloads::bundled_lists() {
            let file = std::fs::read_to_string(dir.join(format!("{}.txt", l.name))).unwrap();
            let lines = file
                .lines()
                .skip_while(|x| x.starts_with('#'))
                .filter(|x| !x.is_empty())
                .count();
            let row = format!("  {:<14}{:>4} payloads", l.name, lines);
            assert!(
                detail.content.contains(&row),
                "no row {row:?} in:\n{}",
                detail.content
            );
        }
        assert!(detail.content.contains("100000"), "{}", detail.content);
    }

    #[test]
    fn topic_names_are_unique_and_steps_start_with_teapot() {
        let mut names: Vec<&str> = TOPICS.iter().map(|t| t.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), TOPICS.len());
        for t in TOPICS {
            assert!(!t.steps.is_empty(), "{}", t.name);
            for s in t.steps {
                assert!(s.command.starts_with("teapot "), "{}", s.command);
            }
        }
    }
}
