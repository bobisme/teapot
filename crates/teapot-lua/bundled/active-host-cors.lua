-- Active checks: host header injection and CORS origin reflection (bn-3vn4).
--
-- Both checks write a header value of teapot's choosing and look at what the
-- server does with it. Both work only at HEADER points: `X-Forwarded-Host`
-- and `Origin` are in the default header list (`[scan] headers`), and `Host`
-- is a point only when the operator adds it to that list.
--
-- Where a request goes. The connection is always made to the destination the
-- base flow went to (the in-scope target); only the header VALUE changes.
-- The values are reserved names under `.invalid` (RFC 2606): they resolve
-- nowhere and teapot never looks them up. A `Host` that disagrees with the
-- request's own authority is refused by the gate (`host-disagrees`) and a
-- `Host` the engagement does not allow is refused too; a refusal is data, the
-- check stops at it and never tries another way. `host.header` declares
-- `foreign_host`, so the planner skips it (and says why) on a destination
-- the pass names by host name.
--
-- A page that lists the request's headers (phpinfo's variable table) shows
-- the value beside the header name; that is not a URL the server built, and
-- host.header leaves it alone.
--
-- Evidence rule for both: the baseline, the changed answer, and a CONTROL
-- (a second, different value that must come back the same way). A value that
-- is echoed once but not the second time is an odd answer, not a finding.
-- The proofs are our own marker values, never a value from the target.
--
-- Nothing here writes, deletes or changes state: a single GET-like request
-- per value, as the base flow was.

local t = require("teapot")
local re = t.util.re

-- ---- shared ---------------------------------------------------------------------------

local function lower(s)
  return (tostring(s or ""):lower())
end

-- A regex-safe copy of a marker (letters, digits, dots and dashes only).
local function quoted(s)
  return (s:gsub("[^%w]", "\\%0"))
end

-- ---- host.header ----------------------------------------------------------------------

-- Reserved names that resolve nowhere. Two different ones: the second is the control.
local HOST_A = "tpt-hdr-9137.example.invalid"
local HOST_B = "tpt-hdr-4408.example.invalid"

local HOST_POINTS = { ["host"] = true, ["x-forwarded-host"] = true }

-- How `marker` appears in an answer: "link" (the authority of an href, src or
-- action, or of a Location header), "echo" (anywhere else in the body), or nil.
-- Is every occurrence of `marker` in `body` a line of a header dump (a
-- phpinfo table, a debug page that lists the request headers)? Only an
-- unmistakable STRUCTURE counts, never a word near the value (bn-g3fx): the
-- server variable name (`HTTP_HOST`, `HTTP_X_FORWARDED_HOST`, also inside
-- `$_SERVER['HTTP_HOST']`) followed at once by nothing but separators
-- (spaces, table cells, quotes, `=>`, `=`, `:`), or the header's own name
-- alone in a table cell with the value in the next cell (phpinfo's
-- `<td class="e">Host </td><td class="v">value`). Prose such as
-- `Canonical host: value` is an echo and is never suppressed.
local function header_dump(body, marker, name)
  local env, cell
  if name == "host" then
    env = "HTTP_HOST"
    cell = "Host"
  else
    env = "HTTP_X_FORWARDED_HOST"
    cell = "X[-_]Forwarded[-_]Host"
  end
  -- Anchored at both ends: a token boundary before the name (MYHTTP_HOST is
  -- another name) and at least one separator before the value.
  local sep = "(?:\\s|</?t[dh][^>]*>|=>|[=:'\"\\]\\[,>]){1,12}"
  local label = "(?:(?:^|[^A-Za-z0-9_])" .. env .. sep .. "|<t[dh][^>]*>\\s*" .. cell .. "\\s*</t[dh]>\\s*<t[dh][^>]*>\\s*)"
  local total, dumped = 0, 0
  local at = 1
  while total <= 50 do
    local s, e = body:find(marker, at, true)
    if not s then break end
    total = total + 1
    at = e + 1
  end
  for _ in re.gmatch("(?is)" .. label .. quoted(marker), body) do
    dumped = dumped + 1
    if dumped > 50 then break end
  end
  -- More than 50 occurrences: not all were looked at; decline to suppress.
  if total > 50 then return false end
  return total > 0 and dumped >= total
end

local function appearance(r, marker, name)
  local loc = r:header("location")
  if loc ~= nil and re.find("^(?:[A-Za-z][A-Za-z0-9+.\\-]*:)?//" .. quoted(marker) .. "(?:[:/?#]|$)", loc) then
    return "link"
  end
  local body = r.body
  if type(body) ~= "string" or body == "" then return nil end
  if not body:find(marker, 1, true) then
    -- A body cut at the read limit may hold the name past the cut. That is
    -- INCONCLUSIVE, never evidence: it is never an appearance, and `run`
    -- reports nothing for it.
    return r.truncated and "unseen" or nil
  end
  local link = "(?i)(?:href|src|action)\\s*=\\s*[\"']?(?:[A-Za-z][A-Za-z0-9+.\\-]*:)?//" .. quoted(marker)
  if re.find(link, body) then return "link" end
  -- Every VISIBLE occurrence is a dump structure: not an echo, whether or not
  -- the body was cut (an unseen suffix cannot turn an observed dump into
  -- evidence). A proven `link` above is still allowed from a cut body.
  if name and header_dump(body, marker, name) then return nil end
  return "echo"
end

t.check.active{
  id = "host.header",
  title = "Host header injection",
  severity = "medium",
  confidence = "firm",
  description = "A foreign name sent in the X-Forwarded-Host (or Host) header comes back in a link, a redirect or the page, so the server builds absolute URLs from a header the client controls. A password-reset mail or a cached page then points at a site of the attacker's choosing. The check sends two different reserved names (under .invalid, which resolve nowhere) and reports only when both come back the same way.",
  remediation = "Build absolute URLs from a configured site name, never from Host or X-Forwarded-Host; allow only the names the site serves, and refuse the rest.",
  points = { "header" },
  payloads = 2,
  baselines = 2,
  foreign_host = true,
  run = function(ctx)
    local name = lower(ctx.point.name)
    if not HOST_POINTS[name] then return end
    local base = ctx:baseline()
    local first = ctx:send(ctx.point:with(HOST_A))
    -- A refusal or a challenge says nothing about the site; stop, never retry.
    if first.refused or first.blocked then return end
    local how = appearance(first, HOST_A, name)
    if how == nil then return end
    -- The answer must differ from the unmodified one beyond its own noise.
    local different = ctx:differs(base, first)
    if not different then return end
    -- A cut body that does not show the name is no evidence (the active-check
    -- API has no coverage channel and a report would be a finding): nothing is
    -- reported. docs/limits.md lists it.
    if how == "unseen" then return end
    -- The control: another value follows the same way.
    local second = ctx:send(ctx.point:with(HOST_B))
    if second.refused or second.blocked then return end
    local again = appearance(second, HOST_B, name)
    if again == nil then return end
    if again == "unseen" then return end
    local firm = how == "link" and again == "link"
    -- The retest rule: where the foreign name came back.
    local loc = first:header("location")
    local rule = "res.body:" .. HOST_A
    if loc ~= nil and loc:find(HOST_A, 1, true) then
      rule = "res.header:location=" .. HOST_A
    end
    ctx:report{
      confidence = firm and "firm" or "tentative",
      evidence = { base, first, { second, role = "control" } },
      detail = {
        point = ctx.point.id,
        header = name,
        appears = how,
        control_appears = again,
        marker_length = #HOST_A,
        -- true while the finding reproduces: the foreign name is in the answer.
        verify = rule,
      },
    }
  end,
}

-- ---- cors.reflect ---------------------------------------------------------------------

local ORIGIN_A = "https://tpt-cors-9137.example.invalid"
local ORIGIN_B = "https://tpt-cors-4408.example.invalid"

local function allow_origin(r)
  local v = r:header("access-control-allow-origin")
  if v == nil then return nil end
  return (v:match("^%s*(.-)%s*$"))
end

local function with_credentials(r)
  local v = r:header("access-control-allow-credentials")
  return v ~= nil and lower(v):match("^%s*(.-)%s*$") == "true"
end

-- Whether the answer echoes exactly `origin`. A wildcard or `null` is never
-- an echo of ours: those policies are the passive pack's (cors.wildcard-credentials,
-- cors.null-origin), and are not reported again here.
local function echoes(r, origin)
  return allow_origin(r) == origin
end

t.check.active{
  id = "cors.reflect",
  title = "CORS reflects an arbitrary Origin",
  severity = "high",
  confidence = "firm",
  description = "The server copied an Origin it cannot know into Access-Control-Allow-Origin. With Access-Control-Allow-Credentials: true any site can read the response with the visitor's cookies. The check sends two different reserved origins (under .invalid) and reports only when both are echoed exactly; a fixed allow-list never echoes them. A wildcard or null policy is not an echo and is left to the passive pack.",
  remediation = "Compare the Origin header against an explicit allow-list and echo it only on a match; never reflect it unchecked, and never combine a reflected origin with credentials.",
  points = { "header" },
  payloads = 2,
  baselines = 2,
  run = function(ctx)
    if lower(ctx.point.name) ~= "origin" then return end
    local base = ctx:baseline()
    local first = ctx:send(ctx.point:with(ORIGIN_A))
    if first.refused or first.blocked then return end
    if not echoes(first, ORIGIN_A) then return end
    -- The control: a second, different origin is echoed too (an allow-list
    -- would have refused both, a stale cache would repeat the first).
    local second = ctx:send(ctx.point:with(ORIGIN_B))
    if second.refused or second.blocked then return end
    if not echoes(second, ORIGIN_B) then return end
    local creds = with_credentials(first) and with_credentials(second)
    ctx:report{
      confidence = creds and "firm" or "tentative",
      severity = creds and "high" or "low",
      evidence = { base, first, { second, role = "control" } },
      detail = {
        point = ctx.point.id,
        credentials = creds,
        origin_length = #ORIGIN_A,
        -- true while the finding reproduces (`findings repro --verify` sends
        -- the finding's own request, with this origin in it).
        verify = "res.header:access-control-allow-origin=" .. ORIGIN_A,
      },
    }
  end,
}
