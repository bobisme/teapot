-- Passive checks: cookie flags and session tokens in URLs (bn-3j26).
--
-- Read-only: each check looks at a response (or request) teapot already
-- captured and never sends. A cookie finding is judged once per HOST and
-- cookie name (scope = "host", point = response-cookie:<name>): a cookie a
-- site re-sets on every page is one finding, not one per page. A finding
-- names the cookie and never holds its value: the value is dropped while
-- the Set-Cookie line is parsed and no later code can see it.
--
-- When a check does NOT fire:
--   * only "session-like" cookies are judged for Secure, HttpOnly and
--     SameSite: a name with a session, sid, token, auth, jwt, login, sso or
--     remember word in it, or any __Host-/__Secure- cookie (the site called
--     it sensitive). Names that are deliberately readable or public never
--     are: anything with csrf, xsrf, consent, locale, lang or theme in it
--     (a CSRF cookie must be readable by script).
--   * a Set-Cookie that deletes a cookie (empty value, Max-Age <= 0, or an
--     Expires in 1970) is not judged, and a cookie is judged as the LAST line
--     of its identity (name, Domain, Path) in the response leaves it: an
--     earlier line that a later one corrects or deletes is not reported.
--   * Secure is judged on http responses too, with "tentative" confidence:
--     a browser would not store a Secure cookie from plain http at all, so
--     the real fault there is the transport, and the check says so.
--   * the prefix rules apply to any __Host-/__Secure- cookie, session-like
--     or not: a cookie that breaks its own prefix is a mistake whatever it
--     holds (browsers reject it).
--   * a session token in a URL needs a known session parameter name and a
--     value of 12 characters or more (a short value is not a token).

local t = require("teapot")
local complete = require("completeness")

local MAX_REPORTS = 16

-- Printable ASCII only, bounded: names come from hostile responses and a
-- finding detail is JSON.
local function clean(s, max)
  if s == nil then return nil end
  s = s:gsub("[^ -~]", "?")
  return s:sub(1, max or 200)
end

-- A parsed Set-Cookie: the name and its flags. The value is never kept.
local function parse(line)
  local pair, rest = line:match("^([^;]*)(.*)$")
  local name, value = pair:match("^%s*([^=]-)%s*=%s*(.-)%s*$")
  if not name or name == "" then return nil end
  local attrs = {}
  for a in rest:gmatch(";([^;]*)") do
    local k, v = a:match("^%s*([^=%s]+)%s*=?%s*(.-)%s*$")
    if k then attrs[k:lower()] = v end
  end
  local max_age = tonumber(attrs["max-age"] or "")
  local expires = attrs["expires"]
  local deleting = value == ""
    or (max_age ~= nil and max_age <= 0)
    or (expires ~= nil and (expires:find("1970") or expires:find("1969")) ~= nil)
  return {
    name = name,
    deleting = deleting,
    secure = attrs["secure"] ~= nil,
    httponly = attrs["httponly"] ~= nil,
    samesite = attrs["samesite"] and attrs["samesite"]:lower() or nil,
    path = attrs["path"],
    domain = attrs["domain"],
  }
end

local MAX_COOKIES = 64
local MAX_LINES = 128

-- The directory a cookie gets when Set-Cookie names no Path, or one that
-- does not start with "/" (RFC 6265 5.1.4, 5.2.4).
local function default_path(path)
  local p = (path or "/"):match("^[^?#]*")
  if p:sub(1, 1) ~= "/" then return "/" end
  local dir = p:match("^(.*)/[^/]*$")
  if dir == nil or dir == "" then return "/" end
  return dir
end

-- The identity a browser stores a cookie under (RFC 6265 5.3 step 11): the
-- name, the domain (the request host when Domain is absent, so a host-only
-- line and `Domain=<the host>` are one cookie) and the path (the request's
-- default path when Path is absent or does not start with "/").
local function identity(flow, c)
  local host = (flow.request.host or ""):lower():gsub("%.$", "")
  local domain = c.domain and c.domain:lower():gsub("^%.", "") or ""
  if domain == "" then domain = host end
  local path = c.path
  if not path or path:sub(1, 1) ~= "/" then path = default_path(flow.request.path) end
  return c.name .. "\0" .. domain .. "\0" .. path
end

-- The cookies this response leaves in a browser, one per identity (see
-- `identity`), at most MAX_COOKIES judged. The lines are read in wire order
-- and the last line of an identity wins: a later line that adds a flag
-- corrects an earlier one, and a later deletion leaves no cookie to judge
-- (bn-g3fx). More lines than are read, or more cookies than are judged, is
-- said in `view` (a line not read may be the one that wins).
local function cookies(flow, view)
  local resp = flow.response
  if not resp then return {} end
  local final, order = {}, {}
  for n, line in ipairs(resp.headers:get_all("set-cookie")) do
    if n > MAX_LINES then
      view:note("cookie-cap")
      break
    end
    local c = parse(line)
    if c then
      local key = identity(flow, c)
      if final[key] == nil then order[#order + 1] = key end
      final[key] = c
    end
  end
  local out = {}
  for _, key in ipairs(order) do
    local c = final[key]
    if not c.deleting then
      if #out < MAX_COOKIES then
        out[#out + 1] = c
      else
        view:note("cookie-cap")
      end
    end
  end
  return out
end

-- Findings plus the coverage record in one return value.
-- Every cookie finding here is ABSENCE evidence (a flag is not there; a later
-- duplicate Set-Cookie of the same name, past the cap, may carry it and wins in
-- a browser), so a response with cookies left unread gives coverage only.
-- `dropped` is true when reports past MAX_REPORTS were left out: they are
-- findings not made, said as `report-cap` beside the ones kept.
local function done(out, view, dropped)
  if out and view:complete() then
    if dropped then view:note("report-cap") end
    return view:attach(out)
  end
  return view:finish(nil)
end

-- Adds `r`, the report about the cookie named exactly `name`, to `out`
-- while fewer than MAX_REPORTS are kept; `kept` holds the exact names kept.
-- True when it was left out and its cookie name is not among the kept ones
-- (a finding not made). Exact names, never the finding point: the point is
-- lower-cased and cut, so `Sess0` and `sess0`, or two names that share
-- their first 100 bytes, are distinct cookies with one point (bn-oyg7).
-- Another identity (Domain, Path) of a kept name is not a new finding.
local function keep(out, kept, r, name)
  if #out < MAX_REPORTS then
    out[#out + 1] = r
    kept[name] = true
    return false
  end
  return not kept[name]
end

local PREFIXES = { "__host-", "__secure-" }

local function prefix_of(name)
  local lower = name:lower()
  for _, p in ipairs(PREFIXES) do
    if lower:sub(1, #p) == p then return p end
  end
  return nil
end

local PUBLIC = { "csrf", "xsrf", "consent", "locale", "lang", "theme" }
local WORDS = { "token", "jwt", "login", "remember" }
local SEGMENTS = { sid = true, tok = true, auth = true, sso = true, session = true }

-- Whether the cookie is one the site relies on for identity or sessions.
local function session_like(c)
  local lower = c.name:lower()
  for _, w in ipairs(PUBLIC) do
    if lower:find(w, 1, true) then return false end
  end
  if prefix_of(c.name) then return true end
  if lower:find("sess", 1, true) then return true end
  for _, w in ipairs(WORDS) do
    if lower:find(w, 1, true) then return true end
  end
  for seg in lower:gmatch("%a+") do
    if SEGMENTS[seg] then return true end
  end
  return false
end

local function report(flow, c, problem, extra)
  local detail = {
    cookie = clean(c.name, 100),
    problem = problem,
    scheme = flow.request.scheme,
    host = clean(flow.request.host, 255),
    example_path = clean(flow.request.path, 200),
    secure = c.secure,
    httponly = c.httponly,
    samesite = c.samesite and clean(c.samesite, 20) or nil,
  }
  if extra then
    for k, v in pairs(extra) do detail[k] = v end
  end
  return {
    scope = "host",
    point = "response-cookie:" .. clean(c.name, 100):lower(),
    detail = detail,
  }
end

-- Runs `judge(c)` over the session-like cookies; its non-nil results are the
-- reports.
local function each_session_cookie(flow, judge)
  local out, dropped
  local kept = {}
  local view = complete.view(nil)
  for _, c in ipairs(cookies(flow, view)) do
    if session_like(c) then
      local r = judge(c)
      if r then
        out = out or {}
        dropped = keep(out, kept, r, c.name) or dropped
      end
    end
  end
  return done(out, view, dropped)
end

t.check.passive{
  id = "cookies.no-secure",
  title = "Session cookie is set without the Secure flag",
  severity = "low",
  confidence = "firm",
  description = "A session cookie is set without Secure, so a browser also sends it over plain http where a network attacker can read it. Over a plain-http response the cookie is exposed regardless (confidence is lower there).",
  remediation = "Add the Secure attribute to the Set-Cookie header, and serve the site over HTTPS only.",
  run = function(flow)
    local https = flow.request.scheme == "https"
    return each_session_cookie(flow, function(c)
      if c.secure then return nil end
      local r = report(flow, c, "no Secure flag")
      if not https then
        r.confidence = "tentative"
        r.detail.note = "set over plain http: the cookie crosses the network in clear whatever its flags"
      end
      return r
    end)
  end,
}

t.check.passive{
  id = "cookies.no-httponly",
  title = "Session cookie is set without the HttpOnly flag",
  severity = "low",
  confidence = "firm",
  description = "A session cookie is readable by page scripts (no HttpOnly), so any cross-site scripting flaw can steal the session.",
  remediation = "Add the HttpOnly attribute to the Set-Cookie header of session cookies.",
  run = function(flow)
    return each_session_cookie(flow, function(c)
      if c.httponly then return nil end
      return report(flow, c, "no HttpOnly flag")
    end)
  end,
}

t.check.passive{
  id = "cookies.no-samesite",
  title = "Session cookie is set without a SameSite attribute",
  severity = "info",
  confidence = "firm",
  description = "A session cookie has no SameSite (or an invalid value). Current browsers default to Lax, older ones send the cookie on every cross-site request, which makes cross-site request forgery easier.",
  remediation = "Add SameSite=Lax (or Strict) to the Set-Cookie header.",
  run = function(flow)
    return each_session_cookie(flow, function(c)
      local s = c.samesite
      if s == "lax" or s == "strict" or s == "none" then return nil end
      return report(flow, c, s and "invalid SameSite value" or "no SameSite attribute")
    end)
  end,
}

t.check.passive{
  id = "cookies.host-prefix",
  title = "A __Host- cookie breaks the prefix rules",
  severity = "low",
  confidence = "firm",
  description = "A cookie named with the __Host- prefix must be Secure, have Path=/ and no Domain. Browsers reject one that does not, so the protection the name promises is not there.",
  remediation = "Set Secure and Path=/ and drop the Domain attribute, or stop using the __Host- prefix.",
  run = function(flow)
    local out, dropped
    local kept = {}
    local view = complete.view(nil)
    for _, c in ipairs(cookies(flow, view)) do
      if prefix_of(c.name) == "__host-" then
        local problems = {}
        if not c.secure then problems[#problems + 1] = "no Secure" end
        if c.path ~= "/" then problems[#problems + 1] = "Path is not /" end
        if c.domain then problems[#problems + 1] = "has a Domain" end
        if #problems > 0 then
          out = out or {}
          local r = report(flow, c, "breaks the __Host- rules", { broken = problems })
          dropped = keep(out, kept, r, c.name) or dropped
        end
      end
    end
    return done(out, view, dropped)
  end,
}

t.check.passive{
  id = "cookies.secure-prefix",
  title = "A __Secure- cookie is set without Secure",
  severity = "low",
  confidence = "firm",
  description = "A cookie named with the __Secure- prefix must carry the Secure attribute. Browsers reject one that does not, so the protection the name promises is not there.",
  remediation = "Add Secure to the Set-Cookie header, or stop using the __Secure- prefix.",
  run = function(flow)
    local out, dropped
    local kept = {}
    local view = complete.view(nil)
    for _, c in ipairs(cookies(flow, view)) do
      if prefix_of(c.name) == "__secure-" and not c.secure then
        out = out or {}
        local r = report(flow, c, "__Secure- cookie without Secure")
        dropped = keep(out, kept, r, c.name) or dropped
      end
    end
    return done(out, view, dropped)
  end,
}

-- A session token in the URL ----------------------------------------------

local SESSION_PARAMS = {
  sid = true, sess = true, session = true, sessid = true, sessionid = true,
  session_id = true, phpsessid = true, jsessionid = true,
}
local TOKEN_PARAMS = { access_token = true, auth_token = true, authtoken = true }

t.check.passive{
  id = "cookies.session-in-url",
  title = "A session token travels in the URL",
  severity = "medium",
  confidence = "firm",
  description = "A request carries what looks like a session identifier in its URL. URLs end up in server and proxy logs, browser history and Referer headers, so anyone who sees one can take over the session.",
  remediation = "Keep session identifiers in cookies (Secure, HttpOnly); never accept them in the query string or path.",
  run = function(flow)
    local out
    -- One report per finding point, in the order first seen: query_pairs()
    -- keeps duplicates, and a repeated `sid` is the same finding, so repeats
    -- never take the room of a distinct point (bn-oyg7). A distinct point
    -- past MAX_REPORTS is a finding not made: `report-cap` beside the kept.
    local view = complete.view(nil)
    local points = {}
    local function add(name, where, confidence)
      local point = where .. ":" .. clean(name, 60):lower()
      if points[point] then return end
      points[point] = true
      out = out or {}
      if #out >= MAX_REPORTS then
        view:note("report-cap")
        return
      end
      out[#out + 1] = {
        point = point,
        confidence = confidence,
        detail = {
          parameter = clean(name, 60),
          location = where == "request-query" and "query string" or "path parameter",
          example_path = clean(flow.request.path, 200),
        },
      }
    end
    local pairs_ = flow.request:query_pairs()
    -- Engine.IO (socket.io) and SockJS put their transport id in `sid` of the
    -- query: it names a connection, not a login session (bn-g3fx). They are
    -- Engine.IO is told by all three: a protocol version it speaks (3 or
    -- 4), one of its transports, and a `socket.io` or `engine.io` path
    -- segment. Any one alone (`/account?transport=car&sid=...`,
    -- `/account?EIO=4&transport=websocket&sid=...`) is not enough.
    -- ONE coherent tuple: exactly one EIO of 3 or 4, exactly one transport
    -- of polling or websocket, exactly one sid, and the path's LAST segment
    -- is `socket.io` or `engine.io` (`/socket.io/account` is not the
    -- endpoint). A duplicate or conflicting value leaves the sid reportable.
    local eios, kinds, sids = 0, 0, 0
    local eio_ok, kind_ok = false, false
    for _, pair in ipairs(pairs_) do
      local n = pair.name:lower()
      local v = pair.value:lower()
      if n == "eio" then
        eios = eios + 1
        eio_ok = v == "3" or v == "4"
      elseif n == "transport" then
        kinds = kinds + 1
        kind_ok = v == "polling" or v == "websocket"
      elseif n == "sid" then
        sids = sids + 1
      end
    end
    local p0 = (flow.request.path or ""):lower():match("^[^?#]*")
    local last
    for seg in p0:gmatch("[^/]+") do last = seg end
    local on_path = last == "socket.io" or last == "engine.io"
    local transport = eios == 1 and kinds == 1 and sids == 1 and eio_ok and kind_ok and on_path
    for _, pair in ipairs(pairs_) do
      local name = pair.name:lower()
      if #pair.value >= 12 and not (transport and name == "sid") then
        if SESSION_PARAMS[name] then
          add(pair.name, "request-query", nil)
        elseif TOKEN_PARAMS[name] then
          add(pair.name, "request-query", "tentative")
        end
      end
    end
    local path = flow.request.path
    if path then
      local v = path:lower():match(";jsessionid=([^/?;]+)")
      if v and #v >= 12 then add("jsessionid", "request-path", nil) end
    end
    if out then return view:attach(out) end
    return nil
  end,
}
