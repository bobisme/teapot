-- @NAME@.lua: a teapot command script, made by `teapot scripts new command @NAME@`.
--
-- A command is a new `teapot` command written in Lua. While an engine that
-- loaded this script runs, `teapot @CMD@ count` and `teapot @CMD@ probe`
-- exist in the CLI, the TUI palette and the control socket.
--
-- HOW SCRIPTS RUN (the two-state model)
--   Every script is loaded into two separate Lua states, each on its own thread.
--   * Commands (t.command) run in the CHECK state, as jobs. A command CAN wait:
--     t.http.send and t.flows.* are for commands, and what a command sends
--     meets the scope, the pass and the ceiling like any other request.
--   * Hooks (t.on) run in the HOOK state, in the path of live traffic, and can
--     never wait. See `teapot scripts new hook` for a template.
--   Global and file-level variables are NOT shared between the two states:
--   each one has its own copy of this file. To share data, use t.store, a
--   key/value store kept by teapot for this script and visible to both.
--
-- NEXT STEPS
--   teapot scripts check @NAME@   find mistakes without running anything
--   teapot scripts reload        load the script into the running engine
--   teapot @CMD@ count --help    the help written below
--   A script in a project's .teapot/scripts/ also needs `teapot scripts trust @NAME@`.

local t = require("teapot")

-- t.command(name, { help, args, mutates, level }, function(args) ... end)
-- name:    dotted lowercase words; it may not start with a built-in noun.
-- args:    each { name = "snake_case", type = "string" | "integer" | "number"
--          | "boolean" | "flow", required = false, positional = false, help = "..." }
--          A string that can hold a credential (under a name like `key` or `auth`)
--          adds secret = true, or redact = "header" | "body" | "set" | "url" |
--          "cookie" | "filter" so the audit log never holds its value;
--          redact = "kept" says it is no value (an id, a count), never a filter:
--          a filter can hold a URL or a credential term. A name like token,
--          password, header, body, url or filter is recorded safely without
--          either.
-- mutates: false for a command that only reads (the default is true).
-- level:   1 runs without asking; 2 (the default) needs --yes off a terminal.
-- What the function returns is the command's JSON result.
t.command("@CMD@.count", {
  help = "Count the recorded flows that match a filter",
  args = {
    { name = "filter", type = "string", positional = true, redact = "filter", help = "A `teapot flows list` filter (default: in:scope)" },
  },
  mutates = false,
  level = 1,
}, function(args)
  local flows = t.flows.list(args.filter or "in:scope")
  return {
    count = #flows,
    more = flows.cut or false,
    -- Written by the hook template's response hook, when this script has one.
    json_responses = t.store.get("json-responses"),
  }
end)

-- A command may send requests and wait for the answers. t.http.send returns
-- the response and the new flow's id; a refusal (scope, pass) raises an error
-- that carries the reason and the fix.
t.command("@CMD@.probe", {
  help = "Send one GET request and report the status",
  args = {
    { name = "url", type = "string", positional = true, required = true, help = "The URL to request" },
  },
}, function(args)
  local response, id = t.http.send({ method = "GET", url = args.url })
  t.store.set("last-probe", { url = args.url, status = response.status })
  return { flow = id, status = response.status }
end)
