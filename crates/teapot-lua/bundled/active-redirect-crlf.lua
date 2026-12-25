-- Active checks: open redirect and CRLF / header injection (bn-j2ux).
--
-- Both run only in a scan, send only through ctx:send (the scan's budget,
-- scope and gate) and never follow anything: the proof is always read from
-- the answer to the one request that carried the payload.
--
-- redirect.open
--   Writes a reserved name that resolves nowhere (example.invalid,
--   RFC 2606) into a parameter in three shapes: an absolute URL, a
--   scheme-relative one (//host/) and a backslash one (/\host/). The answer
--   is a finding only when its `Location` (a 3xx answer) or its
--   <meta http-equiv="refresh"> (a 2xx page) PARSES as a URL whose host is
--   exactly the payload's host. A Location on the same site that carries the
--   target only in its query (/login?next=https://example.invalid/), or a
--   page that merely shows the text, is not a redirect to it. A second,
--   different reserved host is the control: `firm` only when it is
--   redirected to in the same way; when the site answers the control
--   differently the first answer was a single odd one and nothing is
--   reported; `tentative` when the control could not be sent.
--   When the parameter's own value is an absolute http(s) URL, four more
--   shapes keep that value where an allow-list check on the whole string
--   looks for it (see ALLOW_SHAPES): bn-35jk.
--
-- crlf.header
--   Writes a line break and a header line of a marker name into a parameter
--   (CRLF, bare LF, and in the thorough profile bare CR). The proof is a NEW
--   header FIELD of the marker name, with the marker value, in the parsed
--   response head. The marker text inside another header's value or in the
--   body is silent: that is a reflection, not an injection. A second marker
--   name is the control: `firm` only when it appears too and the first does
--   not (the field comes from the payload, not from the site); otherwise
--   nothing is reported, and `tentative` when the control could not be sent.
--   How a payload
--   with line breaks is written is the payload writer's business
--   (teapot_core::points): it escapes them in a query, form, JSON and path
--   point, and refuses them in a header or cookie point, so those classes are
--   not declared here.
--
-- Evidence is the baseline, the answer and the control. Nothing from the
-- target's answer is copied into a finding except the payload teapot wrote.

local t = require("teapot")
local re = t.util.re

local function clean(s, max)
  if s == nil then return nil end
  s = tostring(s):gsub("[^ -~]", "?")
  return s:sub(1, max or 200)
end

-- ---------------------------------------------------------------------------
-- Open redirect
-- ---------------------------------------------------------------------------

local HOST_A = "example.invalid"
local HOST_B = "check-b.example.invalid"

-- A shape writes `h` (a reserved host) into a value. `make(h, o)` is the
-- value; `host(h, o)` is the host a redirect it caused must go to. `o` is the
-- parameter's original value (`o.url`) and its host (`o.host`): the allow-list
-- shapes (bn-35jk) need it, and are tried only when the original is an
-- absolute http(s) URL, the one case where an application checks a value
-- against a list. Each keeps the original where a "contains" or "starts with"
-- check on the whole value looks for it:
--   * `https://h/?x=<original>`   the original sits in the query
--   * `https://h/#<original>`     the original sits in the fragment
--   * `https://<orig-host>.h/`    the original host is a label of ours
--   * `https://<orig-host>@h/`    the original host is the user-info
local function same_host(h) return h end
local SHAPES = {
  { name = "absolute", make = function(h) return "https://" .. h .. "/" end, host = same_host },
  { name = "scheme-relative", make = function(h) return "//" .. h .. "/" end, host = same_host },
  { name = "backslash", make = function(h) return "/\\" .. h .. "/" end, host = same_host },
}

local ALLOW_SHAPES = {
  { name = "allowlist-query",
    make = function(h, o) return "https://" .. h .. "/?x=" .. o.url end, host = same_host,
    template = "https://<reserved-host>/?x=<original>" },
  { name = "allowlist-fragment",
    make = function(h, o) return "https://" .. h .. "/#" .. o.url end, host = same_host,
    template = "https://<reserved-host>/#<original>" },
  { name = "allowlist-subdomain",
    make = function(h, o) return "https://" .. o.host .. "." .. h .. "/" end,
    host = function(h, o) return o.host .. "." .. h end,
    template = "https://<original-host>.<reserved-host>/" },
  { name = "allowlist-userinfo",
    make = function(h, o) return "https://" .. o.host .. "@" .. h .. "/" end, host = same_host,
    template = "https://<original-host>@<reserved-host>/" },
}

-- The original value as `{ url, host }` when it is an absolute http(s) URL
-- with a plain host name, else nil.
local function original_of(value)
  if type(value) ~= "string" or #value > 512 then return nil end
  local m = re.match([[^(?i:https?)://([A-Za-z0-9.-]{1,100})(?::[0-9]{1,5})?(?:[/?#]|$)]], value)
  if not m then return nil end
  return { url = value, host = m[1]:lower() }
end

-- The host a browser would go to for `url`, lower case, or nil when `url`
-- stays on the site (a path, a query, a fragment, or no authority at all).
-- A backslash counts as a slash, as in a browser for http(s). Only the
-- authority is read: text in a path or a query never matches. It is read by
-- bytes: one that is no UTF-8 does not end it.
local function authority_host(url)
  if type(url) ~= "string" then return nil end
  local s = url:sub(1, 2048):gsub("\\", "/")
  local m = re.match([[^\s*(?:[hH][tT][tT][pP][sS]?:)?/{2,}((?-u:[^/?#])*)]], s)
  if not m then return nil end
  local authority = m[1]
  authority = re.gsub([[(?-u)^.*@]], authority, "")
  if authority:sub(1, 1) ~= "[" then
    authority = re.gsub([[:[0-9]*$]], authority, "")
  end
  authority = re.gsub([[\.+$]], authority, "")
  if authority == "" then return nil end
  return authority:lower()
end

-- The target of the first <meta http-equiv="refresh"> of an HTML page.
local function meta_target(body)
  if type(body) ~= "string" or #body == 0 then return nil end
  local ok, doc = pcall(t.html.parse, body)
  if not ok then return nil end
  local found, nodes = pcall(function()
    return doc:select("meta[http-equiv=refresh i]")
  end)
  if not found then return nil end
  for i = 1, math.min(#nodes, 8) do
    local content = nodes[i]:attr("content")
    if content then
      local m = re.match([[(?i)^\s*[0-9.]*\s*[;,]?\s*(?:url\s*=\s*)?['"]?([^'"]*)]], content:sub(1, 2048))
      if m and m[1] and m[1] ~= "" then return m[1] end
    end
  end
  return nil
end

-- How `r` redirects to `host`: "location", "meta", or nil.
local function redirects_to(r, host)
  local status = r.status
  if not status then return nil end
  if status >= 300 and status < 400 then
    if authority_host(r.headers["location"]) == host then return "location" end
  elseif status >= 200 and status < 300 then
    if authority_host(meta_target(r.body)) == host then return "meta" end
  end
  return nil
end

t.check.active{
  id = "redirect.open",
  title = "Open redirect",
  severity = "low",
  description = "A parameter decides where the application redirects the visitor, and it accepted an address on another site: the answer's Location (or a meta refresh) went to the host teapot wrote there. An attacker can send a victim a link on this site that lands on a site of the attacker's choice, which makes phishing links look trustworthy and can leak tokens that travel in the URL.",
  remediation = "Redirect only to paths on this site, or to targets chosen from a fixed list by key. If a full URL must be accepted, parse it and compare its host with an allow list; refuse URLs that start with // or \\ and URLs with a user-info part.",
  points = { "query", "body" },
  -- Worst case: the three shapes, then (a URL-valued parameter only) the
  -- four allow-list shapes, then the control. A parameter that does not hold
  -- an absolute URL stays at 3 + 1 as before bn-35jk.
  payloads = { quick = 2, standard = 8, thorough = 8 },
  baselines = 2,
  -- bn-36jp: NOT gated on the probe stage. Redirect filters commonly honour
  -- only a value that looks like a URL or a path and fall back to the same
  -- target for anything else, so the probe's marker can leave the answer
  -- unchanged at a parameter that redirects to example.invalid. It costs 3
  -- sends at a parameter whose value is not a URL.
  run = function(ctx)
    local point = ctx.point
    if not point then return end
    -- A parameter that already carries the reserved name proves nothing.
    if tostring(point.value or ""):lower():find(HOST_A, 1, true) then return end

    local orig = original_of(point.value)
    local shapes = SHAPES
    if orig then
      shapes = {}
      for _, sh in ipairs(SHAPES) do shapes[#shapes + 1] = sh end
      for _, sh in ipairs(ALLOW_SHAPES) do shapes[#shapes + 1] = sh end
    end

    local hit
    for _, shape in ipairs(shapes) do
      local r = ctx:send(point:with(shape.make(HOST_A, orig)))
      -- A refusal, a challenge and an answer that did not come whole say
      -- nothing about the page, and are not tried again.
      if r.refused or r.blocked or r.class ~= "answered" then return end
      local via = redirects_to(r, shape.host(HOST_A, orig))
      if via then
        hit = { shape = shape, response = r, via = via }
        break
      end
    end
    if not hit then return end

    -- The control: another reserved host in the same shape must be
    -- redirected to as well, or the first answer was a coincidence.
    local control = ctx:send(point:with(hit.shape.make(HOST_B, orig)))
    -- An answer that does not repeat it is a single odd answer: no finding.
    -- A control that could not be sent (ceiling, refusal, challenge) leaves
    -- the finding tentative.
    local confirmed = false
    if control.class == "answered" then
      if redirects_to(control, hit.shape.host(HOST_B, orig)) ~= hit.via then return end
      confirmed = true
    end

    local base = ctx:baseline()
    local evidence = { base, hit.response }
    if control.flow then evidence[#evidence + 1] = { control, role = "control" } end
    local verify
    if hit.via == "location" then
      verify = "status:3xx res.header:location=" .. HOST_A
    else
      verify = 'status:2xx res.body:"refresh" res.body:"' .. HOST_A .. '"'
    end
    ctx:report{
      confidence = confirmed and "firm" or "tentative",
      evidence = evidence,
      detail = {
        point = clean(point.id, 200),
        location = clean(point.location, 32),
        name = clean(point.name, 100),
        via = hit.via,
        shape = hit.shape.name,
        -- Never the value written when it holds the captured original (it
        -- may carry a credential): a template with placeholders instead.
        payload = hit.shape.template or hit.shape.make(HOST_A),
        reserved_host = HOST_A,
        status = hit.response.status,
        confirmed = confirmed,
        verify = verify,
      },
    }
  end,
}

-- ---------------------------------------------------------------------------
-- CRLF and header injection
-- ---------------------------------------------------------------------------

local MARKER_A = { name = "X-Tpt-Crlf-A7k2", value = "tpt0a7" }
local MARKER_B = { name = "X-Tpt-Crlf-B9m4", value = "tpt0b9" }

local BREAKS = {
  { name = "crlf", text = "\r\n" },
  { name = "lf", text = "\n" },
  { name = "cr", text = "\r" },
}

local function injection(marker, breaks)
  return "tptcrlf" .. breaks.text .. marker.name .. ": " .. marker.value
end

-- Whether the parsed response head has a header FIELD `marker` with its
-- value (a name in a value, or text in the body, is not one).
local function has_field(r, marker)
  local v = r.headers[marker.name:lower()]
  return type(v) == "string" and v:match("^%s*(.-)%s*$") == marker.value
end

t.check.active{
  id = "crlf.header",
  title = "Header injection through line breaks (CRLF)",
  severity = "medium",
  description = "A parameter's value is written into a response header without its line breaks removed: a carriage return and line feed in the value ended the header and started a new one, and the answer carried a header field of the name teapot wrote. An attacker can set cookies, redirect, or (in older stacks) split the response and poison a cache.",
  remediation = "Refuse or strip CR and LF from any value written into a response header, and use the framework's header API, which rejects them.",
  points = { "query", "body", "path" },
  payloads = { quick = 2, standard = 3, thorough = 4 },
  baselines = 2,
  -- bn-36jp: a value written into a response header carries the probe
  -- stage's marker there too (a reflection in a header): a point that does
  -- not reflect, error or change writes no header.
  needs_reaction = true,
  run = function(ctx)
    local point = ctx.point
    if not point then return end

    local hit
    for _, breaks in ipairs(BREAKS) do
      local r = ctx:send(point:with(injection(MARKER_A, breaks)))
      -- A refusal (the writer refuses what a point cannot carry), a
      -- challenge and an incomplete answer: stop, never retry.
      if r.refused or r.blocked or r.class ~= "answered" then return end
      if has_field(r, MARKER_A) then
        hit = { breaks = breaks, response = r }
        break
      end
    end
    if not hit then return end

    -- The control: a second marker name in the same shape must appear as a
    -- field and the first must not, so the field is made by the payload.
    local control = ctx:send(point:with(injection(MARKER_B, hit.breaks)))
    -- An answer that does not repeat it, or one that shows the first marker
    -- again (a site that adds it to every answer), is no finding. A control
    -- that could not be sent leaves the finding tentative.
    local confirmed = false
    if control.class == "answered" then
      if not has_field(control, MARKER_B) or has_field(control, MARKER_A) then return end
      confirmed = true
    end

    local base = ctx:baseline()
    local evidence = { base, hit.response }
    if control.flow then evidence[#evidence + 1] = { control, role = "control" } end
    ctx:report{
      confidence = confirmed and "firm" or "tentative",
      evidence = evidence,
      detail = {
        point = clean(point.id, 200),
        location = clean(point.location, 32),
        name = clean(point.name, 100),
        breaks = hit.breaks.name,
        header = MARKER_A.name,
        status = hit.response.status,
        confirmed = confirmed,
        verify = "res.header:" .. MARKER_A.name:lower() .. "=" .. MARKER_A.value,
      },
    }
  end,
}
