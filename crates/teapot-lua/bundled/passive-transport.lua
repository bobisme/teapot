-- Passive checks: transport and caching (bn-3cr6).
--
-- Read-only: each check looks at a response (and the request it answered)
-- teapot already captured and never sends. Judged per endpoint.
--
-- When a check does NOT fire:
--   * mixed content is judged on https HTML pages only, and only for
--     subresources named with a literal http:// URL (script, stylesheet,
--     frame, object, embed, image, audio, video). A hyperlink to an http
--     page is navigation, not a load. Addresses on this machine (localhost,
--     127.x, ::1) are trustworthy to a browser and are skipped, and a page
--     that sends `upgrade-insecure-requests` has its http loads upgraded.
--   * a sensitive form is one with a password field or a card number, card
--     security code field; its target must resolve to http://, to a host
--     that is not this machine. A search form, or a form on an https page
--     that posts to https, is never judged.
--   * a cacheable authenticated response needs a request that proves it is
--     personal (an Authorization header, or a cookie that looks like a
--     session) AND an answer that says any cache may keep it (an explicit
--     `public`, or s-maxage > 0) without private, no-store or no-cache and
--     without Vary on Cookie or Authorization. A response with no
--     Cache-Control at all is not judged: it is the default, not a choice.
--     Only HTML and JSON are judged: a script or an image sent to a signed-in
--     browser is cached on purpose.

local t = require("teapot")
local complete = require("completeness")
local re = t.util.re

local MAX_BODY = 1048576
local MAX_FIELDS = 200
local MAX_NAMES = 64
local MAX_HEADER = 8192

local function clean(s, max)
  if s == nil then return nil end
  s = tostring(s):gsub("[^ -~]", "?")
  return s:sub(1, max or 200)
end

local function kind_of(resp)
  local ctype = resp.headers:get("content-type")
  if not ctype then return "" end
  return ctype:lower():match("^%s*([^;%s]+)") or ""
end

local function is_html(kind)
  return kind == "text/html" or kind == "application/xhtml+xml"
end

-- The response, its body (cut to 1 MiB) and the completeness view of what
-- was read (an engine cut, this cut) of a 2xx HTML page. A body that exists
-- but is not here, or an empty one the engine cut, gives no body and a view
-- that says so.
local function html_page(flow)
  local resp = flow.response
  if not resp then return nil end
  local method = flow.request.method
  if method ~= "GET" and method ~= "POST" then return nil end
  local status = resp.status
  if not status or status < 200 or status > 299 or status == 204 or status == 205 or status == 206 then
    return nil
  end
  if not is_html(kind_of(resp)) then return nil end
  local body = resp.body
  if body == nil then
    if complete.unread(resp) then return resp, nil, complete.view(resp) end
    return nil
  end
  local view = complete.view(resp)
  if #body == 0 then
    -- Empty and complete is a clean nothing; empty because the engine cut
    -- it is coverage (`body-cut-by-engine`).
    if view:complete() then return nil end
    return resp, nil, view
  end
  if #body > MAX_BODY then
    body = body:sub(1, MAX_BODY)
    view:note("read-cut")
  end
  return resp, body, view
end

local function this_machine(host)
  if not host then return false end
  host = host:lower()
  return host == "localhost" or host:find("%.localhost$") ~= nil or host:find("^127%.") ~= nil
    or host == "[::1]" or host == "::1"
end

-- Mixed content ----------------------------------------------------------

-- selector, attribute, kind (active loads can change the page; display
-- loads only show something).
local LOADS = {
  { "script[src]", "src", "script", true },
  { "iframe[src]", "src", "frame", true },
  { "frame[src]", "src", "frame", true },
  { "object[data]", "data", "object", true },
  { "embed[src]", "src", "embed", true },
  { "img[src]", "src", "image", false },
  { "audio[src]", "src", "media", false },
  { "video[src]", "src", "media", false },
  { "source[src]", "src", "media", false },
}

local function http_host(url)
  if not url then return nil end
  local host = url:match("^%s*[Hh][Tt][Tt][Pp]://([^/?#%s]*)")
  if not host then return nil end
  host = host:match("([^@]*)$"):gsub(":%d*$", "")
  return host
end

t.check.passive{
  id = "transport.mixed-content",
  title = "An https page loads content over plain http",
  severity = "medium",
  confidence = "firm",
  description = "An HTTPS page loads a script, stylesheet, frame or other resource from an http:// URL. A network attacker can replace what is loaded, and a replaced script runs with the page's full rights; browsers block or upgrade such loads, so the page may also simply break.",
  remediation = "Load every resource over https (or with a relative or protocol-relative URL), and add Content-Security-Policy: upgrade-insecure-requests as a safety net.",
  run = function(flow)
    if flow.request.scheme ~= "https" then return nil end
    local resp, body, view = html_page(flow)
    if not resp then return nil end
    for _, v in ipairs(resp.headers:get_all("content-security-policy")) do
      if v:lower():find("upgrade-insecure-requests", 1, true) then return nil end
    end
    if not body then return view:finish(nil) end
    if not re.find("(?i)http://", body) then return view:finish(nil) end
    local ok, doc = pcall(t.html.parse, body, flow.request.url)
    if not ok then
      view:note("parse-failed")
      return view:finish(nil)
    end
    if doc.cut ~= nil then view:note("parser-cut") end
    local active, display, tags, hosts, seen = 0, 0, {}, {}, {}
    for _, load in ipairs(LOADS) do
      -- Only the elements whose attribute holds `http:` at all: every one of
      -- them is inspected, up to the HTML API's own bound (then coverage).
      local selector = load[1]:gsub("%[(%a+)%]", '[%1*="http:" i]')
      local ok_select, nodes = pcall(doc.select, doc, selector)
      if not ok_select then
        view:note("select-failed")
      else
        if nodes.truncated then view:note("node-bound") end
        for _, node in ipairs(nodes) do
          local host = http_host(node:attr(load[2]))
          if host and not this_machine(host) then
            if load[4] then active = active + 1 else display = display + 1 end
            tags[load[3]] = true
            if not seen[host] and #hosts < 5 then
              seen[host] = true
              hosts[#hosts + 1] = clean(host, 100)
            end
          end
        end
      end
    end
    -- A stylesheet is an active load too.
    local ok_link, links = pcall(doc.select, doc, 'link[href*="http:" i]')
    if not ok_link then
      view:note("select-failed")
    else
      if links.truncated then view:note("node-bound") end
      for _, node in ipairs(links) do
        local rel = (node:attr("rel") or ""):lower()
        local host = http_host(node:attr("href"))
        if host and rel:find("stylesheet", 1, true) and not this_machine(host) then
          active = active + 1
          tags.stylesheet = true
          if not seen[host] and #hosts < 5 then
            seen[host] = true
            hosts[#hosts + 1] = clean(host, 100)
          end
        end
      end
    end
    if active + display == 0 then return view:finish(nil) end
    local kinds = {}
    for k in pairs(tags) do kinds[#kinds + 1] = k end
    table.sort(kinds)
    return view:attach({
      point = "response-body:mixed-content",
      severity = active > 0 and "medium" or "low",
      detail = {
        active = active,
        display = display,
        loads = kinds,
        hosts = hosts,
        example_path = clean(flow.request.path, 200),
      },
    })
  end,
}

-- Sensitive forms over http ---------------------------------------------------

local CARD_NAMES = { "cardnum", "card_num", "card-num", "cardnumber", "ccnum", "cc_num", "cc-num", "ccnumber",
  "cvv", "cvc", "csc", "securitycode", "security_code" }

local function sensitive_kind(field)
  if field.kind == "password" then return "password" end
  local name = (field.name or ""):lower()
  if name ~= "" and field.kind ~= "hidden" then
    for _, w in ipairs(CARD_NAMES) do
      if name:find(w, 1, true) then return "card" end
    end
  end
  return nil
end

t.check.passive{
  id = "transport.form-http",
  title = "A password or card form submits over plain http",
  severity = "medium",
  confidence = "firm",
  description = "A form that asks for a password or card details sends it to an http:// address. Anyone on the network path can read it, and an active attacker can swap the form's target.",
  remediation = "Serve the page and the form's target over https only (and redirect http to https with HSTS); never use an http:// form action.",
  run = function(flow)
    local resp, body, view = html_page(flow)
    if not resp then return nil end
    if not body then return view:finish(nil) end
    if not re.find("(?i)<form", body) then return view:finish(nil) end
    if not re.find("(?i)password|card|cvv|cvc|ccnum|csc|security", body) then
      return view:finish(nil)
    end
    local ok, doc = pcall(t.html.parse, body, flow.request.url)
    if not ok then
      view:note("parse-failed")
      return view:finish(nil)
    end
    local ok_forms, forms = pcall(doc.forms, doc)
    if not ok_forms then
      view:note("parser-budget")
      return view:finish(nil)
    end
    view:parsed_list(forms, "forms-truncated")
    if doc.cut ~= nil then view:note("parser-cut") end
    local found = {}
    for _, form in ipairs(forms) do
      local action = form.action
      local host = action and http_host(action)
      -- Only a form that posts to an http host is scanned for a sensitive
      -- field (every form is looked at; the fields up to MAX_FIELDS).
      local sensitive
      if host and not this_machine(host) then
        if form.fields_truncated or #(form.fields or {}) > MAX_FIELDS then
          view:note("field-cap")
        end
        for i, field in ipairs(form.fields or {}) do
          if i > MAX_FIELDS then break end
          sensitive = sensitive_kind(field)
          if sensitive then break end
        end
      end
      if sensitive and host and not this_machine(host) and #found < 5 then
        found[#found + 1] = {
          action_host = clean(host, 100),
          action_path = clean((action:match("^%a+://[^/?#]*([^?#]*)") or ""), 100),
          method = clean(form.method, 10),
          holds = sensitive,
          page_scheme = flow.request.scheme,
        }
      end
    end
    if #found == 0 then return view:finish(nil) end
    return view:attach({
      point = "response-body:form-http",
      detail = {
        forms = found,
        example_path = clean(flow.request.path, 200),
      },
    })
  end,
}

-- Cacheable authenticated responses ------------------------------------------

-- Cookie names that mean a session (the cookies pack's rule, by name only:
-- the value is never read).
local SESSION_SEGMENTS = { sid = true, tok = true, auth = true, sso = true, session = true }
local PUBLIC_WORDS = { "csrf", "xsrf", "consent", "locale", "lang", "theme" }
local SESSION_WORDS = { "sess", "token", "jwt", "login", "remember" }

local function session_cookie_name(name)
  local lower = name:lower()
  for _, w in ipairs(PUBLIC_WORDS) do
    if lower:find(w, 1, true) then return false end
  end
  for _, w in ipairs(SESSION_WORDS) do
    if lower:find(w, 1, true) then return true end
  end
  for seg in lower:gmatch("%a+") do
    if SESSION_SEGMENTS[seg] then return true end
  end
  return false
end

-- "authorization", "session" or nil: why the request is personal. Only
-- names are looked at.
local function personal(req, view)
  if req.headers:has("authorization") then return "authorization" end
  local n = 0
  for _, line in ipairs(req.headers:get_all("cookie")) do
    if #line > MAX_HEADER then view:note("cookie-header-cap") end
    for name in line:sub(1, MAX_HEADER):gmatch("([^=;%s]+)=") do
      n = n + 1
      if n > MAX_NAMES then
        view:note("cookie-name-cap")
        return nil
      end
      if session_cookie_name(name) then return "session" end
    end
  end
  return nil
end

-- The cache directives of a response, as a table.
local function directives(resp, view)
  local d = {}
  for _, line in ipairs(resp.headers:get_all("cache-control")) do
    if #line > 2000 then view:note("cache-control-cap") end
    for token in line:sub(1, 2000):gmatch("[^,]+") do
      local name, value = token:lower():match("^%s*([%a%-]+)%s*=?%s*\"?(%d*)")
      if name then d[name] = value ~= "" and tonumber(value) or true end
    end
  end
  return d
end

t.check.passive{
  id = "transport.cacheable-auth",
  title = "A personal response may be stored by shared caches",
  severity = "low",
  confidence = "tentative",
  description = "A response to a request that carried a session cookie or an Authorization header says any cache may keep it (Cache-Control: public or s-maxage). A shared cache (a proxy, a CDN) could then serve one user's page to another. Judged from the headers: only the site knows whether the page really is personal.",
  remediation = "Send Cache-Control: no-store (or private) on every response that depends on who is signed in, and Vary: Cookie where a page differs by cookie.",
  run = function(flow)
    local resp = flow.response
    if not resp or flow.request.method ~= "GET" or resp.status ~= 200 then return nil end
    local kind = kind_of(resp)
    if not (is_html(kind) or kind:find("json$")) then return nil end
    local view = complete.view(nil)
    local who = personal(flow.request, view)
    if not who then return view:finish(nil) end
    local d = directives(resp, view)
    if d["private"] or d["no-store"] or d["no-cache"] then return nil end
    -- A prohibiting directive may sit in the unread part of an over-long
    -- value: absence evidence, so coverage only from an incomplete view.
    if not view:complete() then return view:finish(nil) end
    local shared = d["public"] == true or (type(d["s-maxage"]) == "number" and d["s-maxage"] > 0)
    if not shared then return view:finish(nil) end
    if type(d["s-maxage"]) == "number" and d["s-maxage"] == 0 then return nil end
    if d["s-maxage"] == nil and type(d["max-age"]) == "number" and d["max-age"] == 0 then return nil end
    for _, v in ipairs(resp.headers:get_all("vary")) do
      local lower = v:lower()
      if lower:find("cookie", 1, true) or lower:find("authorization", 1, true) or lower:find("*", 1, true) then
        return nil
      end
    end
    local authorization = who == "authorization"
    return view:attach({
      point = "response-header:cache-control",
      severity = authorization and "medium" or "low",
      confidence = authorization and "firm" or "tentative",
      detail = {
        request_has = who,
        cache_control = clean(resp.headers:get("cache-control"), 200),
        example_path = clean(flow.request.path, 200),
      },
    })
  end,
}
