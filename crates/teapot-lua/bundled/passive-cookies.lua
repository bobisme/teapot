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
--     Expires in 1970) is not judged.
--   * Secure is judged on http responses too, with "tentative" confidence:
--     a browser would not store a Secure cookie from plain http at all, so
--     the real fault there is the transport, and the check says so.
--   * the prefix rules apply to any __Host-/__Secure- cookie, session-like
--     or not: a cookie that breaks its own prefix is a mistake whatever it
--     holds (browsers reject it).
--   * a session token in a URL needs a known session parameter name and a
--     value of 12 characters or more (a short value is not a token).

local t = require("teapot")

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

local function cookies(flow)
  local out = {}
  local resp = flow.response
  if not resp then return out end
  for _, line in ipairs(resp.headers:get_all("set-cookie")) do
    local c = parse(line)
    if c and not c.deleting and #out < 64 then out[#out + 1] = c end
  end
  return out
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
  local out
  for _, c in ipairs(cookies(flow)) do
    if session_like(c) then
      local r = judge(c)
      if r then
        out = out or {}
        if #out < MAX_REPORTS then out[#out + 1] = r end
      end
    end
  end
  return out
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
    local out
    for _, c in ipairs(cookies(flow)) do
      if prefix_of(c.name) == "__host-" then
        local problems = {}
        if not c.secure then problems[#problems + 1] = "no Secure" end
        if c.path ~= "/" then problems[#problems + 1] = "Path is not /" end
        if c.domain then problems[#problems + 1] = "has a Domain" end
        if #problems > 0 then
          out = out or {}
          if #out < MAX_REPORTS then
            out[#out + 1] = report(flow, c, "breaks the __Host- rules", { broken = problems })
          end
        end
      end
    end
    return out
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
    local out
    for _, c in ipairs(cookies(flow)) do
      if prefix_of(c.name) == "__secure-" and not c.secure then
        out = out or {}
        if #out < MAX_REPORTS then
          out[#out + 1] = report(flow, c, "__Secure- cookie without Secure")
        end
      end
    end
    return out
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
    local function add(name, where, confidence)
      out = out or {}
      if #out < MAX_REPORTS then
        out[#out + 1] = {
          point = where .. ":" .. clean(name, 60):lower(),
          confidence = confidence,
          detail = {
            parameter = clean(name, 60),
            location = where == "request-query" and "query string" or "path parameter",
            example_path = clean(flow.request.path, 200),
          },
        }
      end
    end
    for _, pair in ipairs(flow.request:query_pairs()) do
      local name = pair.name:lower()
      if #pair.value >= 12 then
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
    return out
  end,
}
