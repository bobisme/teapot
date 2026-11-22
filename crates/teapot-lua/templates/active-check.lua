-- @NAME@.lua: a teapot active check, made by `teapot scripts new active-check @NAME@`.
--
-- WHAT AN ACTIVE CHECK IS
--   It runs only in a scan (`teapot scan start`), never on live traffic. The
--   scan calls `run(ctx)` once for every selected endpoint and insertion point
--   (a query parameter, a body field, a header, a cookie, ...). It sends only
--   through `ctx:send`: every send is counted against the scan's request
--   budget and checked against the engagement rules and the scope, so a check
--   cannot reach a host the rules refuse. t.http.send is not for checks.
--   Passive checks and lead rules never send: `teapot scripts new passive-check`.
--
-- WHAT ctx HOLDS
--   ctx.point     the insertion point: location, name, class, and the original
--                 value; ctx.point:with(value) is the edited request that
--                 sends `value` there
--   ctx.flow      the base flow (read only)
--   ctx:send(r)   send an edited request; returns a response (status, headers,
--                 body text cut to a limit, time, blocked, refused). `blocked` is
--                 true when the answer is a challenge, and `refused` names why a
--                 send was not made: neither is the page's content, so compare
--                 nothing with it
--   ctx:baseline()      what the point's answers look like without a payload
--   ctx:differs(a, b)   whether two responses differ more than the baseline's noise
--   ctx:report{...}     record a finding: confidence, detail, evidence = responses
--   Every call can wait for the network; the scan runs many checks at once.
--
-- PAYLOADS
--   Keep the payloads of a check few and harmless. `payloads` declares the
--   most ctx:send calls one run makes (default 8, 16, 32 for quick, standard,
--   thorough): the scan's estimate counts it and a send past it is refused.
--   This template sends one marker made of letters and digits that no
--   server runs as code, and reports only when it comes back unchanged.
--
-- NEXT STEPS
--   teapot scripts check @NAME@   find mistakes without running anything
--   teapot scripts reload        load the script into the running engine
--   A script in a project's .teapot/scripts/ also needs `teapot scripts trust @NAME@`.
--   teapot checks list           the check is listed, with its health
--   teapot scan start --help     how a scan picks its checks and its budget

local t = require("teapot")

t.check.active{
  -- <family>.<name>: lower-case letters, digits and "-".
  id = "custom.@CMD@",
  title = "A query value is reflected unchanged",
  severity = "info",          -- info low medium high critical
  confidence = "tentative",   -- tentative firm certain
  description = "The value of a parameter appears in the response as it was sent. That alone is not a vulnerability; it shows where a value can reach the page.",
  remediation = "Encode a value for the place where it is written into the page.",
  profile = "standard",       -- quick standard thorough
  points = { "query", "body" }, -- the point classes this check tests (default: all)
  payloads = 1,               -- ctx:send calls one run makes (or {quick = .., standard = .., thorough = ..})

  run = function(ctx)
    -- A marker: letters and digits only, with nothing a parser or a shell reads.
    local marker = "tpt" .. "probe" .. "9137"
    local response = ctx:send(ctx.point:with(marker))
    -- A challenge or a refused send says nothing about the page.
    if response.blocked or response.refused then
      return
    end
    local body = response.body
    if body and body:find(marker, 1, true) then
      ctx:report{
        confidence = "tentative",
        detail = { point = ctx.point.name, location = ctx.point.location, marker = marker },
        evidence = { response },
      }
    end
  end,
}
