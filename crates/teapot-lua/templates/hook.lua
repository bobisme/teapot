-- @NAME@.lua: a teapot hook script, made by `teapot scripts new hook @NAME@`.
--
-- HOW SCRIPTS RUN (the two-state model)
--   Every script is loaded into two separate Lua states, each on its own thread.
--   * Hooks (t.on) run in the HOOK state, in the path of live traffic. A hook
--     must be quick and can never wait: t.http.send and t.flows.* raise an
--     error there, because waiting would stop every connection.
--   * Commands (t.command) run in the CHECK state, which can wait for the
--     network. See `teapot scripts new command` for a template.
--   Global and file-level variables are NOT shared between the two states:
--   each one has its own copy of this file. To share data, use t.store, a
--   key/value store kept by teapot for this script and visible to both.
--
-- NEXT STEPS
--   teapot scripts check @NAME@   find mistakes without running anything
--   teapot scripts reload        load the script into the running engine
--   A script in a project's .teapot/scripts/ also needs `teapot scripts trust @NAME@`.
--   A hook that fails 20 times in a row is disabled until the next reload.

local t = require("teapot")

-- t.on(event, [{ filter = "..." },] function(flow) ... end)
-- Events: request_headers, request, response_headers, response,
-- websocket_message, flow_error, tls_connect, start, stop.
-- The filter is the language of `teapot flows list`. It is checked when the
-- script loads and applied before Lua runs, so a flow that does not match
-- costs nothing. Edits are allowed on flows in scope only.
t.on("request", { filter = "in:scope method:post" }, function(flow)
  -- Headers keep their order and casing; :set replaces the first match.
  flow.request.headers:set("X-Debug", "1")
  flow:tag("debug-header")
end)

t.on("response", { filter = "type:json" }, function(flow)
  local body = flow.response:json()
  if type(body) == "table" and body.debug then
    flow:tag("debug-enabled")
    -- The note is assigned, not called: `flow.note = text`.
    flow.note = "the server answered with debug set"
  end
  -- Keep a count where a command of this script can read it (see above).
  t.store.set("json-responses", (t.store.get("json-responses") or 0) + 1)
end)

-- A hook may log; lines go to the engine's log with this script's name.
t.log.info("@NAME@ loaded")
