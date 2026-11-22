-- @NAME@.lua: a teapot passive check, made by `teapot scripts new passive-check @NAME@`.
--
-- WHAT A PASSIVE CHECK IS
--   It looks at flows that already went through the proxy and never sends a
--   request: `run(flow)` is called for every in-scope flow, in the check state,
--   with a read-only flow. t.http.send, t.http.send_all and every command that
--   changes something raise `not-in-passive` there; reads (t.flows.get,
--   t.sessions.list) work. A check that has to send is an active check:
--   `teapot scripts new active-check`.
--
-- WHAT IT RETURNS
--   Nothing (the flow is fine), one report table, or a list of report tables.
--   Each report becomes a finding, or adds this flow as evidence to the finding
--   that already exists for the same check and endpoint. A report may hold:
--     scope = "endpoint" (default) or "host" (one finding for the whole host),
--     point = "p1:query:id", severity, confidence, title, description (each
--     instead of the check's own), detail (any table: what you saw), note (text
--     about this flow).
--   Put names, not secret values, in detail and note: findings are redacted,
--   but a value that is not in a known secret format is kept as written.
--
-- NEXT STEPS
--   teapot scripts check @NAME@   find mistakes without running anything
--   teapot scripts reload        load the script into the running engine
--   teapot checks list           the check is listed, with its health
--   A script in a project's .teapot/scripts/ also needs `teapot scripts trust @NAME@`.
--   teapot findings list         where the findings of the check appear
--   A check that fails or runs out of budget on many flows is disabled; see
--   `teapot checks show custom.@CMD@`.

local t = require("teapot")

t.check.passive{
  -- <family>.<name>: lower-case letters, digits and "-". It is the check's name
  -- in `checks list`, in findings and in a baseline. Change "custom" to a family
  -- that says what the check is about (headers, cookies, disclosure, ...).
  id = "custom.@CMD@",
  title = "X-Content-Type-Options is missing",
  severity = "low",           -- info low medium high critical
  confidence = "firm",        -- tentative firm certain
  description = "The response has no X-Content-Type-Options header, so a browser may guess the type of the content and run a file the server meant as data.",
  remediation = "Send X-Content-Type-Options: nosniff on every response.",
  profile = "quick",          -- quick standard thorough: the smallest scan profile that runs it
  methods = { "GET", "POST" }, -- optional: only flows with these methods

  run = function(flow)
    -- flow.request and flow.response are read-only here; flow.response is nil
    -- for a flow that has no response (an error, a tunnel).
    local response = flow.response
    if not response or response.status ~= 200 then
      return
    end
    -- Header names are not case sensitive.
    if response.headers:has("X-Content-Type-Options") then
      return
    end
    return {
      detail = { header = "X-Content-Type-Options", status = response.status },
      note = "the response to " .. flow.request.method .. " " .. flow.request.path
        .. " has no X-Content-Type-Options header",
    }
  end,
}
