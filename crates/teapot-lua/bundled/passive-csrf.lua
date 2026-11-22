-- Passive checks: anti-forgery tokens on state-changing forms (bn-zuh1).
--
-- Read-only: the check looks at an HTML page teapot already captured and
-- never sends. What a passive check can and cannot know: it sees a form and
-- the cookies of one response, not the server. A form with no visible token
-- may be protected by a SameSite cookie, a custom header the page's script
-- adds, or an Origin check, so the finding is TENTATIVE and says what was
-- seen: a POST form, no token field, a session cookie that SameSite does not
-- cover.
--
-- When the check does NOT fire:
--   * the page is not a document (2xx GET/POST text/html with a body only);
--   * the form is a GET form, a `dialog`, a search form (it says search in
--     its action, id, name or role, or has a field named q/query/search), a
--     login form (exactly one password field), a form with no fields, or a
--     form that posts to another host (that is not this site's forgery);
--   * the form, or the page, carries an anti-forgery token: a field whose
--     name has csrf, xsrf, forgery, authenticity or nonce in it, a hidden
--     field with "token" in its name, or a <meta> or response header of that
--     kind (a script will send it);
--   * there is no sign of a cookie session: the request sent no Cookie and
--     the response set no session-like cookie (with no ambient credential
--     there is nothing for a forged request to ride on);
--   * a session cookie is covered by SameSite=Lax or Strict: seen in this
--     response, or remembered for the host in t.store (at most 16 names per
--     host). A cookie the check has not seen set is not guessed about.
--
-- A browser that treats a cookie with no SameSite as Lax (Chrome does) also
-- limits cross-site POSTs, which is one more reason this is a hint and not a
-- verdict.

local t = require("teapot")

local MAX_BODY = 524288
local MAX_FORMS = 20
local MAX_META = 50
local MAX_NAMES = 16

local function clean(s, max)
  if s == nil then return nil end
  s = tostring(s):gsub("[^ -~]", "?")
  return s:sub(1, max or 200)
end

local function document(flow)
  local resp = flow.response
  if not resp then return nil end
  local method = flow.request.method
  if method ~= "GET" and method ~= "POST" then return nil end
  local status = resp.status
  if not status or status < 200 or status > 299 then return nil end
  if status == 204 or status == 205 or status == 206 then return nil end
  local ctype = resp.headers:get("content-type")
  if not ctype then return nil end
  local kind = ctype:lower():match("^%s*([^;%s]+)")
  if kind ~= "text/html" and kind ~= "application/xhtml+xml" then return nil end
  local disposition = resp.headers:get("content-disposition")
  if disposition and disposition:lower():find("^%s*attachment") then return nil end
  if resp.body_state == "none" then return nil end
  local body = resp.body
  if type(body) ~= "string" or #body == 0 then return nil end
  return resp, body
end

-- Cookies a site relies on for identity; the same rule as the cookie checks.
local PUBLIC = { "csrf", "xsrf", "consent", "locale", "lang", "theme" }
local WORDS = { "token", "jwt", "login", "remember" }
local SEGMENTS = { sid = true, tok = true, auth = true, sso = true, session = true }

local function session_like(name)
  local lower = name:lower()
  for _, w in ipairs(PUBLIC) do
    if lower:find(w, 1, true) then return false end
  end
  if lower:sub(1, 7) == "__host-" or lower:sub(1, 9) == "__secure-" then return true end
  if lower:find("sess", 1, true) then return true end
  for _, w in ipairs(WORDS) do
    if lower:find(w, 1, true) then return true end
  end
  for seg in lower:gmatch("%a+") do
    if SEGMENTS[seg] then return true end
  end
  return false
end

-- Session-like cookies this response sets: name -> whether SameSite is Lax
-- or Strict. Value and other attributes are never kept.
local function set_cookies(resp)
  local out, n = {}, 0
  for _, line in ipairs(resp.headers:get_all("set-cookie")) do
    if n >= 32 then break end
    local pair, rest = line:match("^([^;]*)(.*)$")
    local name, value = pair:match("^%s*([^=]-)%s*=%s*(.-)%s*$")
    if name and name ~= "" and value ~= "" and session_like(name) then
      local same = rest:lower():match(";%s*samesite%s*=%s*(%a+)")
      out[name:lower()] = same == "lax" or same == "strict"
      n = n + 1
    end
  end
  return out
end

local function request_cookie_names(flow)
  local out, n = {}, 0
  for _, line in ipairs(flow.request.headers:get_all("cookie")) do
    for pair in line:gmatch("[^;]+") do
      if n >= 32 then return out end
      local name = pair:match("^%s*([^=%s]+)")
      if name and session_like(name) then
        out[#out + 1] = name:lower()
        n = n + 1
      end
    end
  end
  return out
end

-- Whether the session is covered by SameSite, or nil when there is no
-- session cookie to talk about. Remembers what it sees, per host.
local function samesite_cover(flow, resp)
  local key = clean(
    ("csrf-samesite:%s:%s"):format(flow.request.host, tostring(flow.request.port)),
    250
  )
  local ok, known = pcall(t.store.get, key)
  if not ok or type(known) ~= "table" then known = {} end
  local count = 0
  for _ in pairs(known) do count = count + 1 end
  local fresh = set_cookies(resp)
  local changed = false
  for name, covered in pairs(fresh) do
    if known[name] == nil then
      if count >= MAX_NAMES then break end
      count = count + 1
    end
    if known[name] ~= covered then
      known[name] = covered
      changed = true
    end
  end
  if changed then pcall(t.store.set, key, known) end
  -- The cookies of this exchange: what it set (as set) and what it sent.
  local seen, any, covered = {}, false, false
  for name, c in pairs(fresh) do
    seen[name] = true
    any = true
    covered = covered or c
  end
  for _, name in ipairs(request_cookie_names(flow)) do
    if not seen[name] and known[name] ~= nil then
      any = true
      covered = covered or known[name]
    end
  end
  if not any then return nil end
  return covered
end

local TOKEN_WORDS = { "csrf", "xsrf", "forgery", "authenticity", "nonce" }

local function token_name(name, hidden)
  local lower = name:lower()
  for _, w in ipairs(TOKEN_WORDS) do
    if lower:find(w, 1, true) then return true end
  end
  if hidden and lower:find("token", 1, true) then return true end
  return false
end

local function header_token(resp)
  for _, h in ipairs({ "x-csrf-token", "x-xsrf-token", "csrf-token", "x-csrftoken" }) do
    if resp.headers:get(h) ~= nil then return true end
  end
  return false
end

local function page_token(doc)
  local ok, metas = pcall(doc.select, doc, "meta[name]")
  if not ok or type(metas) ~= "table" then return false end
  for i, m in ipairs(metas) do
    if i > MAX_META then break end
    local name = m:attr("name")
    if name and token_name(name, true) then return true end
  end
  return false
end

local function host_of(url)
  local authority = url:lower():match("^%a[%w+.%-]*://([^/?#]*)")
  if not authority then return nil end
  authority = authority:gsub("^.*@", "")
  return authority:match("^%[([^%]]+)%]") or authority:match("^([^:]+)")
end

local SEARCH = { q = true, query = true, search = true, s = true, keyword = true, keywords = true }

-- Why a form is not judged, or nil when it is state-changing.
local function skip(form, request_host)
  if form.method ~= "post" then return true end
  if type(form.action) ~= "string" then return true end
  local fh = host_of(form.action)
  if fh and fh ~= request_host:lower() then return true end
  local words = ((form.action or "") .. " " .. (form.id or "") .. " " .. (form.name or "")):lower()
  if words:find("search", 1, true) then return true end
  local passwords, fields = 0, 0
  for i, f in ipairs(form.fields) do
    if i > 200 then break end
    fields = fields + 1
    if f.kind == "password" then passwords = passwords + 1 end
    if type(f.name) == "string" and SEARCH[f.name:lower()] then return true end
  end
  if fields == 0 then return true end
  if passwords == 1 then return true end
  return false
end

local function protected(form)
  for i, f in ipairs(form.fields) do
    if i > 200 then break end
    if type(f.name) == "string" and token_name(f.name, f.hidden or f.kind == "hidden") then
      return true
    end
  end
  return false
end

-- The path of a form's action, without query or fragment (they can carry a
-- token), printable and bounded.
local function action_path(action)
  local path = action:match("^%a[%w+.%-]*://[^/?#]*(/[^?#]*)") or "/"
  return clean(path, 120)
end

t.check.passive{
  id = "csrf.form-no-token",
  title = "A state-changing form has no anti-forgery token",
  severity = "low",
  confidence = "tentative",
  description = "A page offers a form that POSTs to this site, carries no field that looks like an anti-forgery token, and the session cookie it relies on is not covered by SameSite=Lax or Strict. A page on another site could then submit the form with the visitor's cookies. Judged from the page and the cookies of one response: the server may check an Origin header, a custom header or a token the page's script adds, which a passive check cannot see.",
  remediation = "Put a per-session anti-forgery token in every state-changing form and verify it on the server, and set SameSite=Lax (or Strict) on the session cookie.",
  run = function(flow)
    -- Remember the SameSite state of every session cookie the host sets,
    -- on any response: the page with the form may come later.
    local any = flow.response
    if any and any.headers:get("set-cookie") ~= nil then samesite_cover(flow, any) end
    local resp, body = document(flow)
    if not resp then return nil end
    if not body:find("<[Ff][Oo][Rr][Mm]") then return nil end
    if header_token(resp) then return nil end
    if #body > MAX_BODY then body = body:sub(1, MAX_BODY) end
    local base = ("%s://%s:%s%s"):format(
      flow.request.scheme or "http",
      flow.request.host,
      tostring(flow.request.port or 80),
      flow.request.path or "/"
    )
    local ok, doc = pcall(t.html.parse, body, base)
    if not ok then
      ok, doc = pcall(t.html.parse, body)
      if not ok then return nil end
    end
    if page_token(doc) then return nil end
    local ok_forms, forms = pcall(doc.forms, doc)
    if not ok_forms or type(forms) ~= "table" then return nil end
    local bad = {}
    for i, form in ipairs(forms) do
      if i > MAX_FORMS then break end
      if not skip(form, flow.request.host) and not protected(form) then
        bad[#bad + 1] = form
      end
    end
    if #bad == 0 then return nil end
    -- Cookie facts last: they touch t.store.
    local covered = samesite_cover(flow, resp)
    if covered ~= false then return nil end
    local listed = {}
    for i, form in ipairs(bad) do
      if i > 5 then break end
      listed[#listed + 1] = {
        action_path = action_path(form.action),
        fields = #form.fields,
      }
    end
    return {
      point = "response-body:form",
      detail = {
        problem = "a POST form with no anti-forgery token and no SameSite cover",
        forms_without_token = #bad,
        forms = listed,
        session_cookie_samesite = "none seen",
        example_path = clean(flow.request.path, 200),
      },
    }
  end,
}
