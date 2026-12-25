-- Lead rules, per flow (bn-1fcx; plan 9.6).
--
-- A lead is a hint that a place is worth a person's attention, never a
-- finding: "this endpoint deserves a closer look, and here is the command".
-- Each rule below is passive and sends nothing: it reads the one captured
-- flow it is given and returns leads.
--
-- Rules for every rule in this file:
--   * Precision over volume. A rule that would fire on most pages of an
--     ordinary site is noise, so each looks for a specific, rarer signal and
--     its weight says how telling that signal is (rarer and more telling
--     weigh more: a redirect driven by a parameter 7, a numeric ID 6, a
--     missing CSRF defence 4). `teapot leads list` also ranks by how few
--     endpoints a rule fires on and by whether the endpoint was tested.
--   * No credential value, and no value at all, ever reaches a lead. A lead
--     names a parameter, a header or a cookie by NAME, says what kind of
--     value it saw ("numeric", "UUID"), and never quotes one. Text from the
--     wire is cut to printable ASCII and bounded (clean()).
--   * The follow-up is a `teapot ...` command with no secret in it. Anything
--     from the flow that goes into one is a name that passes safe_name() or a
--     path prefix of plain words (path_prefix()), so it needs no quoting and
--     cannot add a word to the command; {flow} and {host} are quoted by the
--     engine.
--   * Bounded on hostile input: at most MAX_PARAMS parameters read, values cut
--     at VALUE_MAX bytes, at most a few leads per flow and rule.
--
-- The rules (id, weight, what it looks for):
--   lead.object-id          6  a parameter or path segment that looks like an
--                              object ID (number, UUID, ObjectId, encoded)
--   lead.file-param         7  a parameter that takes a file name or path
--   lead.redirect-param     7  a redirect whose target a parameter drives
--   lead.url-param          6  a parameter that takes a URL
--   lead.graphql-introspection 7  a GraphQL answer that carries the schema
--   lead.admin-path         5  admin, debug, internal or old-version paths
--   lead.upload             5  a file upload
--   lead.reflection         4  a parameter value echoed in the response
--   lead.verbose-error      4  a stack trace or a database error message
--   lead.csrf               4  a state-changing request with no CSRF defence
--   lead.jwt                4  a token with an unusual algorithm, key header
--                              or authority claims, or one the token reader
--                              refuses (a key twice, nesting too deep)
--
-- Not here: "versioned paths when everything else is /v3/" and the rules
-- that compare flows (a value that differs between sessions, endpoints in a
-- script bundle never requested) need more than one flow: they are the
-- engine's cross-flow rules (bn-mnn6). So are the OAuth rules (no `state`,
-- a public client without PKCE, a token in a URL): they group the pieces of
-- one authorization across flows (bn-33mr9, engine leads/oauth.rs).

local t = require("teapot")
local media_type = require("media-type")

local MAX_PARAMS = 64
local VALUE_MAX = 512
local MAX_LEADS = 4

-- ---- Helpers ------------------------------------------------------------------------

-- Printable ASCII only, cut to `max` bytes: text from the wire made safe to
-- show and to store.
local function clean(s, max)
  s = tostring(s == nil and "" or s)
  s = s:gsub("[^ -~]", "?")
  if #s > max then
    s = s:sub(1, max)
  end
  return s
end

-- A name that is safe in a lead's point and in a command: letters, digits,
-- `_`, `.` and `-`, at most 64 bytes.
local function safe_name(name)
  return type(name) == "string" and #name >= 1 and #name <= 64 and name:find("^[%w_%.%-]+$") ~= nil
end

local function status_of(flow)
  local r = flow.response
  return r and r.status or nil
end

-- A message's body as text, or its bytes when it is not text we can decode: a
-- page in another charset, a body cut inside a character, a file in an upload.
-- What the rules look for is ASCII, and stands in the bytes too. Nil when the
-- body was not kept.
local function body_text(msg)
  if msg == nil then
    return nil
  end
  local ok, text = pcall(function()
    return msg:text()
  end)
  if ok and type(text) == "string" then
    return text
  end
  return msg.body
end

-- The media type of a message, "" when it names none.
local function type_of(msg)
  return msg and media_type.of(msg.headers:get_all("content-type")) or ""
end

local function is_json(msg)
  return type_of(msg):find("json", 1, true) ~= nil
end

local function is_textual(msg)
  local kind = type_of(msg)
  return media_type.html(msg.headers:get_all("content-type"))
    or kind:find("^text/") ~= nil
    or kind:find("json", 1, true) ~= nil
    or kind:find("xml", 1, true) ~= nil
    or kind:find("javascript", 1, true) ~= nil
end

local UUID = "^%x%x%x%x%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%x%x%x%x%x%x%x%x$"

local function is_uuid(v)
  return #v == 36 and v:find(UUID) ~= nil
end

local ASSET_EXT = {
  css = true, js = true, mjs = true, map = true, png = true, jpg = true, jpeg = true, gif = true,
  svg = true, ico = true, webp = true, avif = true, woff = true, woff2 = true, ttf = true,
  eot = true, otf = true, mp3 = true, mp4 = true, webm = true, pdf = true,
}

local function is_asset(path)
  local ext = path:match("%.(%w+)$")
  return ext ~= nil and ASSET_EXT[ext:lower()] == true
end

-- The first segments of the request path that are plain words (letters,
-- `_`, `-`, or a version like v2): never an ID, a token or a name from the
-- page. At most `limit` of them.
local function path_prefix(path, limit)
  if type(path) ~= "string" then
    return nil
  end
  local parts = {}
  for seg in path:gmatch("[^/]+") do
    if #parts >= limit then
      break
    end
    if #seg > 32 or not (seg:find("^[%a][%a_%-]*$") or seg:find("^v%d+$")) then
      break
    end
    parts[#parts + 1] = seg
  end
  if #parts == 0 then
    return nil
  end
  return "/" .. table.concat(parts, "/")
end

-- `teapot authz compare` on this host and, when there is one, the plain-word
-- prefix of the path: do other sessions, or none, get the same answer?
local function authz_follow(flow, limit)
  local prefix = path_prefix(flow.request.path, limit or 8)
  local filter = "host:{host}"
  if prefix then
    filter = filter .. " path:" .. prefix
  end
  return "teapot authz compare " .. filter .. " --sessions anon"
end

-- ---- The parameters of a request ------------------------------------------------------

-- Every place a request carries a value, as { class, name, value, at } where
-- class is a lead point class (query, body, path), name its name (the segment
-- number for a path), value the decoded text (cut at VALUE_MAX) and `at` the
-- `--at` spec of the place ("query:id", "form:id", "json:user.id", "path:2")
-- or nil when the name is not safe in a command. Bounded at MAX_PARAMS.
local function request_params(flow)
  local out = {}
  local req = flow.request
  local function add(class, name, value, at)
    if #out >= MAX_PARAMS or type(value) ~= "string" then
      return
    end
    if #value > VALUE_MAX then
      value = value:sub(1, VALUE_MAX)
    end
    out[#out + 1] = { class = class, name = name, value = value, at = at }
  end

  local path = req.path
  if type(path) == "string" then
    local i = 0
    for seg in path:gmatch("[^/]+") do
      i = i + 1
      if i > 16 then
        break
      end
      add("path", tostring(i), seg, "path:" .. i)
    end
  end

  local ok, pairs_ = pcall(function()
    return req:query_pairs()
  end)
  if ok and type(pairs_) == "table" then
    for n, p in ipairs(pairs_) do
      if n > MAX_PARAMS then
        break
      end
      if safe_name(p.name) then
        add("query", p.name, p.value, "query:" .. p.name)
      end
    end
  end

  if type_of(req) == "application/x-www-form-urlencoded" then
    local fok, form = pcall(function()
      return (req:form())
    end)
    if fok and type(form) == "table" then
      -- The last field of a body that was cut may go on: it is not read.
      local whole = req.body_complete == false and #form - 1 or #form
      for n, p in ipairs(form) do
        if n > MAX_PARAMS or n > whole then
          break
        end
        if safe_name(p.name) then
          add("body", p.name, p.value, "form:" .. p.name)
        end
      end
    end
  elseif is_json(req) then
    local jok, doc = pcall(function()
      return (req:json())
    end)
    if jok and type(doc) == "table" then
      -- Two levels of keys, scalars only: json:a and json:a.b.
      local function walk(node, prefix, depth)
        for k, v in pairs(node) do
          if #out >= MAX_PARAMS then
            return
          end
          if safe_name(k) then
            local name = prefix and (prefix .. "." .. k) or k
            local tv = type(v)
            if tv == "string" then
              add("body", name, v, "json:" .. name)
            elseif tv == "number" and math.type(v) == "integer" then
              add("body", name, tostring(v), "json:" .. name)
            elseif tv == "table" and depth < 2 and #name <= 48 then
              walk(v, name, depth + 1)
            end
          end
        end
      end
      walk(doc, nil, 1)
    end
  end
  return out
end

-- ---- The parts of an upload -----------------------------------------------------------
--
-- Each question about an upload is one regex over the whole body: linear in it,
-- and with nothing to count, so nothing a client sends uses up a limit and
-- hides what stands behind it.

-- A header's value piece by piece: a character, a line that goes on in the
-- next, or quoted text as a whole, so that nothing in it is taken for a
-- parameter. And what may stand before a parameter.
local QUOTED = [[(?:[^"\\\n]|\\[^\n]|\n[ \t])*]]
local PIECE = [[(?:[^"\n]|\n[ \t]|"]] .. QUOTED .. [[")]]
local GAP = [[(?:[; \t\r]|\n[ \t])]]

-- The parameter `key` of a header's value: the first of that name, nil when
-- there is none.
local function param(value, key)
  local text = [[=(?:"(]] .. QUOTED .. [[)"|([^;\s"]*))]]
  local m = t.util.re.match("(?i-u)^" .. PIECE .. "*?" .. GAP .. key .. text, value)
  return m and (m[1] or m[2]) or nil
end

-- The longest boundary read. RFC 2046 allows 70 characters, and servers refuse
-- a header line of this length.
local BOUNDARY_MAX = 8192

-- The parts of a multipart/form-data body, to be searched: the body up to its
-- last boundary, and the start of a pattern, up to the value of the
-- Content-Disposition header in the head of a part (it needs a `)` at its end).
-- Nil when the body is none, was not kept, or has no line that is the boundary
-- its type names: then nobody finds a field in it.
--
-- A part ends at a line that is the boundary and nothing else, and no part can
-- hold such a line (RFC 2046, 5.1.1); its head ends at the first empty line.
-- So what a file holds is never read as a head.
local function parts_of(req)
  local body = req.body
  if body == nil or type_of(req) ~= "multipart/form-data" then
    return nil
  end
  local boundary = param(req.headers:get("content-type"), "boundary") or ""
  if #boundary < 1 or #boundary > BOUNDARY_MAX then
    return nil
  end
  local line = "--" .. boundary:gsub("%W", function(c)
    return ("\\x%02x"):format(c:byte())
  end)
  -- Every line ends as the first boundary's does: a client that sends bare
  -- newlines does so throughout.
  local first = t.util.re.match("(?m-u)^" .. line .. "[ \\t]*(\\r?)$", body)
  if first == nil then
    return nil
  end
  local eol = first[1] == "" and "\\n" or "\\r\\n"
  line = "(?-u)(?:\\A|" .. eol .. ")" .. line
  local last = t.util.re.find(line .. "--[ \\t]*(?:" .. eol .. "|\\z)", body)
  return last and body:sub(1, last - 1) or body,
    line .. "[ \\t]*" .. eol .. "(?i:(?:[^\\n]*?[^\\r\\n][^\\n]*\\n)*?content-disposition:"
end

-- ---- lead.object-id ------------------------------------------------------------------

-- Names that are an object reference on their own.
local OBJECT_NOUNS = {
  user = true, uid = true, account = true, acct = true, order = true, invoice = true, doc = true,
  document = true, file = true, item = true, ticket = true, customer = true, profile = true,
  project = true, org = true, team = true, group = true, message = true, msg = true, post = true,
  comment = true, report = true, record = true, object = true, ref = true, member = true,
  employee = true, booking = true, payment = true, subscription = true, thread = true,
}

-- Names that look like an ID but are a token, a trace or a client's own.
local NOT_AN_OBJECT = {
  "session", "sess", "token", "csrf", "xsrf", "nonce", "trace", "request", "correlation",
  "tracking", "visitor", "device", "client", "campaign", "utm", "gclid", "fbclid", "analytics",
  "transaction", "span", "cache", "etag", "version",
}

local function id_like_name(name)
  local n = name:lower()
  for _, bad in ipairs(NOT_AN_OBJECT) do
    if n:find(bad, 1, true) then
      return false
    end
  end
  if n == "id" or n == "guid" or n == "uuid" or n == "oid" or n == "pk" then
    return true
  end
  if OBJECT_NOUNS[n] then
    return true
  end
  return n:find("[_%-%.]id$") ~= nil or name:find("[a-z0-9]Id$") ~= nil or name:find("[a-z0-9]ID$") ~= nil
end

-- Path segments after which a number is a page, not an object.
local NOT_AN_OBJECT_PARENT = {
  page = true, pages = true, p = true, offset = true, limit = true, size = true, per_page = true,
  year = true, month = true, day = true, step = true, v = true, static = true, assets = true,
  img = true, images = true, css = true, js = true, fonts = true, media = true, dist = true,
  build = true, tag = true, tags = true, category = true, categories = true, archive = true,
  archives = true, blog = true, news = true, posts = true, articles = true, events = true,
  calendar = true, date = true, years = true, months = true, days = true,
}

local function is_timestamp(v)
  return (#v == 10 or #v == 13) and v:find("^1%d+$") ~= nil
end

-- What kind of object ID `v` is, or nil. `named` says the name already
-- reads as an ID (or the value sits in a path after a noun).
local function id_kind(v, named)
  if is_uuid(v) then
    return "UUID"
  end
  if not named then
    return nil
  end
  if v:find("^%d+$") and #v <= 18 and not is_timestamp(v) then
    return "numeric"
  end
  if #v == 24 and v:find("^%x+$") then
    return "ObjectId-style hex"
  end
  if #v >= 8 and #v <= 64 and v:find("^[%w%+/_%-]+=*$") and not v:find("^%d+$") then
    local ok, raw = pcall(t.util.base64.decode, (v:gsub("%-", "+"):gsub("_", "/")))
    if ok and type(raw) == "string" and #raw <= 40 then
      if raw:find("^%d+$") or raw:find("^[%a_]+[:_%-]%d+$") or is_uuid(raw) then
        return "encoded (base64)"
      end
    end
  end
  return nil
end

t.lead{
  id = "lead.object-id",
  title = "A parameter looks like an object ID",
  weight = 6,
  run = function(flow)
    local status = status_of(flow)
    local req = flow.request
    if status == nil or status >= 400 or type(req.path) ~= "string" or is_asset(req.path) then
      return
    end
    local params = request_params(flow)
    local parents = {}
    for _, p in ipairs(params) do
      if p.class == "path" then
        parents[tonumber(p.name)] = p.value
      end
    end
    local leads = {}
    for _, p in ipairs(params) do
      if #leads >= MAX_LEADS then
        break
      end
      local named, limit
      if p.class == "path" then
        local index = tonumber(p.name)
        local before = parents[index - 1]
        local after = parents[index + 1]
        -- A number after a plain noun: /orders/1001. Not a page number, not
        -- the first segment, not a file name, not a year before a month.
        named = index >= 2
          and before ~= nil
          and not before:find("%d")
          and not NOT_AN_OBJECT_PARENT[before:lower()]
          and not p.value:find("%.")
          and not (#p.value == 4 and after ~= nil and after:find("^%d%d?$"))
        limit = index - 1
      else
        named = id_like_name(p.name)
      end
      local kind = id_kind(p.value, named)
      if kind then
        local what = p.class == "path" and ("path segment " .. p.name) or (p.class .. " parameter " .. clean(p.name, 64))
        leads[#leads + 1] = {
          detail = what .. " looks like a " .. kind .. " object ID. Other objects' IDs may be reachable by someone who should not see them (IDOR); no value is shown here.",
          point = p.class .. ":" .. p.name,
          follow_up = authz_follow(flow, limit),
        }
      end
    end
    return leads
  end,
}

-- ---- lead.file-param -----------------------------------------------------------------

local FILE_NAMES = {
  file = true, filename = true, file_name = true, filepath = true, file_path = true, path = true,
  pathname = true, dir = true, directory = true, folder = true, doc = true, document = true,
  template = true, tpl = true, include = true, inc = true, load = true, read = true,
  download = true, attachment = true, resource = true, res = true, img = true, image = true,
  logo = true, avatar = true, pdf = true, report = true, export = true, page = true, view = true,
  module = true, layout = true, style = true, theme = true, src = true, source = true,
}

local function url_like(v)
  return v:find("^%a[%w+.%-]*://") ~= nil or v:find("^//") ~= nil
end

-- Names that are a file name only when the value says so (a separator, a
-- traversal or a known file extension): `name` is a person's name as often.
local AMBIGUOUS_NAMES = { name = true, n = true, f = true, fn = true, fname = true, p = true }

local FILE_EXT = {
  txt = true, pdf = true, doc = true, docx = true, xls = true, xlsx = true, csv = true, log = true,
  conf = true, cfg = true, ini = true, xml = true, json = true, yml = true, yaml = true, php = true,
  asp = true, aspx = true, jsp = true, html = true, htm = true, md = true, png = true, jpg = true,
  jpeg = true, gif = true, svg = true, zip = true, tar = true, gz = true, bak = true, sql = true,
  inc = true, tpl = true, tmpl = true, xsl = true, xslt = true, ps1 = true, sh = true, py = true,
  rb = true, pl = true, js = true, css = true, env = true, key = true, pem = true, db = true,
}

-- A value that is a file name or path: a traversal, an absolute path, a
-- directory separator, or (for `strict`) a name with a known file extension
-- or (otherwise) a short letters-only extension.
local function file_like(v, strict)
  if v:find("%.%.[/\\]") or v:find("^/etc/") or v:find("^%a:[/\\]") then
    return true
  end
  if url_like(v) then
    return false
  end
  if v:find("[/\\]") then
    return true
  end
  local ext = v:match("^[%w_%- ]+%.(%a%w?%w?%w?%w?)$")
  if ext == nil then
    return false
  end
  return not strict or FILE_EXT[ext:lower()] == true
end

t.lead{
  id = "lead.file-param",
  title = "A parameter takes a file name or path",
  weight = 7,
  run = function(flow)
    local leads = {}
    for _, p in ipairs(request_params(flow)) do
      if #leads >= MAX_LEADS then
        break
      end
      if p.at and p.class ~= "path" and #p.value >= 2 then
        local lname = p.name:lower()
        local hostile = p.value:find("%.%.[/\\]") ~= nil
        local named = FILE_NAMES[lname] or AMBIGUOUS_NAMES[lname]
        if (named or hostile) and file_like(p.value, AMBIGUOUS_NAMES[lname] and not FILE_NAMES[lname]) then
          leads[#leads + 1] = {
            detail = p.class .. " parameter " .. clean(p.name, 64) .. " takes a file name or path. Path traversal, local file inclusion and arbitrary file reads are the questions; no value is shown here.",
            point = p.class .. ":" .. p.name,
            follow_up = "teapot fuzz start {flow} --at " .. p.at .. " --payloads list:traversal",
          }
        end
      end
    end
    return leads
  end,
}

-- ---- lead.url-param and lead.redirect-param ----------------------------------------------

local URL_NAMES = {
  url = true, uri = true, link = true, href = true, src = true, dest = true, destination = true,
  redirect = true, redirect_url = true, redirect_uri = true, redirecturl = true, redirecturi = true,
  ["return"] = true, return_url = true, returnurl = true, return_to = true, returnto = true,
  next = true, ["goto"] = true, callback = true, callback_url = true, continue = true, target = true,
  forward = true, fetch = true, proxy = true, feed = true, webhook = true, image_url = true,
  avatar_url = true, site = true, domain = true, host = true, to = true, out = true, ["open"] = true,
  success_url = true, cancel_url = true, backurl = true, back = true,
}

local REDIRECT = { [301] = true, [302] = true, [303] = true, [307] = true, [308] = true }

local function replace_with(p, value)
  return "teapot flows replay {flow} --set " .. p.at .. "=" .. value
end

-- The target of a redirect with the scheme and authority taken off.
local function location_path(loc)
  return (loc:gsub("^%a[%w+.%-]*://[^/?#]*", ""))
end

local function redirect_driven(loc, v)
  if #v < 3 then
    return false
  end
  return loc:sub(1, #v) == v or location_path(loc):sub(1, #v) == v
end

t.lead{
  id = "lead.redirect-param",
  title = "A parameter drives a redirect",
  weight = 7,
  run = function(flow)
    local status = status_of(flow)
    if status == nil or not REDIRECT[status] then
      return
    end
    local loc = flow.response.headers:get("location")
    if loc == nil or #loc > 2048 then
      return
    end
    local leads = {}
    for _, p in ipairs(request_params(flow)) do
      if #leads >= MAX_LEADS then
        break
      end
      if p.at and p.class ~= "path" and redirect_driven(loc, p.value) then
        leads[#leads + 1] = {
          detail = p.class .. " parameter " .. clean(p.name, 64) .. " sets where the response redirects to (" .. status .. "). An open redirect, or a place to chain one into a login or OAuth flow; no value is shown here.",
          point = p.class .. ":" .. p.name,
          follow_up = replace_with(p, "https://example.invalid/"),
        }
      end
    end
    return leads
  end,
}

t.lead{
  id = "lead.url-param",
  title = "A parameter takes a URL",
  weight = 6,
  run = function(flow)
    local status = status_of(flow)
    local loc = ""
    if status ~= nil and REDIRECT[status] then
      -- A redirect it drives is lead.redirect-param's.
      loc = flow.response.headers:get("location") or ""
    end
    local leads = {}
    for _, p in ipairs(request_params(flow)) do
      if #leads >= MAX_LEADS then
        break
      end
      if p.at and p.class ~= "path" and not redirect_driven(loc, p.value) then
        local named = URL_NAMES[p.name:lower()] ~= nil
        local takes_url = url_like(p.value) or (named and p.value:find("^/[%w_%-]") ~= nil and #p.value >= 3)
        if takes_url and (named or url_like(p.value)) then
          leads[#leads + 1] = {
            detail = p.class .. " parameter " .. clean(p.name, 64) .. " takes a URL. Server-side request forgery, open redirects and URL parsing differences are the questions; no value is shown here.",
            point = p.class .. ":" .. p.name,
            follow_up = replace_with(p, "https://example.invalid/"),
          }
        end
      end
    end
    return leads
  end,
}

-- ---- lead.reflection -----------------------------------------------------------------

-- Values that are words the page uses anyway, not input worth a look.
local COMMON_VALUES = {
  ["true"] = true, ["false"] = true, null = true, none = true, undefined = true, yes = true,
  on = true, off = true, asc = true, desc = true, json = true, html = true, text = true,
  xml = true, web = true, mobile = true, desktop = true, default = true, all = true, any = true,
  list = true, grid = true, home = true, index = true, main = true, next = true, prev = true,
  previous = true, latest = true, popular = true, search = true, submit = true, login = true,
}

t.lead{
  id = "lead.reflection",
  title = "A parameter value is reflected in the response",
  weight = 4,
  follow_up = "teapot scan start {flow} --checks xss.reflected",
  run = function(flow)
    local status = status_of(flow)
    local resp = flow.response
    if resp == nil or status == nil or status >= 300 or status == 204 then
      return
    end
    if not is_textual(resp) then
      return
    end
    local body
    local leads = {}
    for _, p in ipairs(request_params(flow)) do
      if #leads >= 3 then
        break
      end
      local v = p.value
      if p.class ~= "path" and #v >= 4 and #v <= 200
          and not COMMON_VALUES[v:lower()]
          and not (v:find("^%d+$") and #v < 6) then
        if body == nil then
          body = body_text(resp) or false
        end
        if body == false then
          return
        end
        local how
        if body:find(v, 1, true) then
          how = "as sent"
        else
          local ok, enc = pcall(t.util.html.encode, v)
          if ok and enc ~= v and body:find(enc, 1, true) then
            how = "HTML-escaped"
          end
        end
        local path = flow.request.path
        if how and not (type(path) == "string" and path:find(v, 1, true)) then
          leads[#leads + 1] = {
            detail = p.class .. " parameter " .. clean(p.name, 64) .. " is echoed in the response (" .. how .. "). Whether it can run script depends on where it lands; no value is shown here.",
            point = p.class .. ":" .. p.name,
          }
        end
      end
    end
    return leads
  end,
}

-- ---- lead.admin-path -----------------------------------------------------------------

-- Whole-segment keywords, and prefixes (admin, administrator, adminpanel).
local ADMIN_WORDS = {
  debug = "a debug path", ["__debug__"] = "a debug path", _debug = "a debug path",
  internal = "an internal path", actuator = "a framework management path",
  console = "a console path", staging = "a staging path", phpinfo = "a phpinfo page",
  ["server-status"] = "a server status page", phpmyadmin = "a database admin tool",
  backoffice = "a back-office path", private = "a private path", heapdump = "a heap dump",
  ["swagger-ui"] = "API documentation", ["api-docs"] = "API documentation",
  graphiql = "a GraphQL console", manage = "a management path", management = "a management path",
  v0 = "an old API version", beta = "a pre-release API", legacy = "a legacy path",
  deprecated = "a deprecated path", old = "an old path",
}

local ADMIN_SEGMENTS = {
  admin = true, administrator = true, administration = true, adminpanel = true,
  ["wp-admin"] = true, admincp = true, adminarea = true,
}

local function path_signal(path)
  local seen = 0
  for seg in path:gmatch("[^/]+") do
    seen = seen + 1
    if seen > 12 then
      break
    end
    local s = seg:lower()
    if ADMIN_SEGMENTS[s] or s:find("^admin[%-_]") then
      return "an admin path", seen
    end
    if ADMIN_WORDS[s] then
      return ADMIN_WORDS[s], seen
    end
  end
  return nil
end

t.lead{
  id = "lead.admin-path",
  title = "An admin, debug, internal or legacy path",
  weight = 5,
  run = function(flow)
    local status = status_of(flow)
    local path = flow.request.path
    if status == nil or type(path) ~= "string" or is_asset(path) then
      return
    end
    -- It answered, or it answered "not you": a 404 says it is not there.
    if not (status < 400 or status == 401 or status == 403) then
      return
    end
    local what, at = path_signal(path)
    if not what then
      return
    end
    local answer = status < 400 and "answered" or ("refused the request with " .. status)
    return {
      detail = "the path has a segment that is " .. what .. "; the server " .. answer .. ". Is it reachable without the rights it should need?",
      follow_up = authz_follow(flow, at),
    }
  end,
}

-- ---- lead.csrf -----------------------------------------------------------------------

local STATE_CHANGING = { POST = true, PUT = true, PATCH = true, DELETE = true }

local CSRF_WORDS = { "csrf", "xsrf", "authenticity", "forgery", "verificationtoken", "nonce", "requested-with" }

local function mentions_csrf(text)
  for _, w in ipairs(CSRF_WORDS) do
    if text:find(w, 1, true) then
      return true
    end
  end
  return false
end

-- Whether a field called `name` (lower case) is an anti-forgery token.
local function csrf_name(name)
  return mentions_csrf(name) or name == "_token" or name == "token"
end

-- A field's name that csrf_name takes, in the head of a part and in a form.
local CSRF_ANY = "(?:" .. table.concat(CSRF_WORDS, "|") .. ")"
local CSRF_PART = PIECE .. "*?" .. GAP .. [[name=(?:"(?:(?:[^"\\\n]|\\[^\n])*?]] .. CSRF_ANY
  .. [[|_?token")|[^;\s"]*?]] .. CSRF_ANY .. [[|_?token[;\s])]]
local CSRF_FIELD = "(?i-u)(?:^|&)(?:[^=&]*?" .. CSRF_ANY .. "|_?token(?:[=&]|$))"

-- The first bytes of a body that is no upload, where any mention of a defence
-- counts: what is a name in it nobody knows.
local CSRF_TEXT = 65536

-- Whether the request's body has an anti-forgery field; nil when that cannot
-- be told, since it was not read whole. Bytes, not text: it need not be UTF-8.
--
-- Of an upload only the names of its fields count, never what a file holds or
-- is called. Of any other body a mention at its start counts, and of a form
-- the names behind that too.
local function body_mentions_csrf(req)
  if req.body_state == "none" then
    return false
  end
  local body = req.body
  if body == nil or req.body_complete == false then
    return nil
  end
  local parts, head = parts_of(req)
  if parts then
    return t.util.re.find(head .. CSRF_PART .. ")", parts) ~= nil
  end
  return mentions_csrf(body:sub(1, CSRF_TEXT):lower())
    or type_of(req) == "application/x-www-form-urlencoded" and t.util.re.find(CSRF_FIELD, body) ~= nil
end

t.lead{
  id = "lead.csrf",
  title = "A state-changing request has no CSRF defence",
  weight = 4,
  follow_up = "teapot flows replay {flow} --header 'Origin: https://attacker.invalid'",
  run = function(flow)
    local req = flow.request
    local method = type(req.method) == "string" and req.method:upper() or ""
    local status = status_of(flow)
    if not STATE_CHANGING[method] or status == nil or status >= 400 then
      return
    end
    local cookie = req.headers:get("cookie")
    if cookie == nil or #cookie == 0 or req.headers:has("authorization") then
      return
    end
    if is_json(req) then
      return
    end
    local path = (req.path or ""):lower()
    if path:find("login", 1, true) or path:find("signin", 1, true) or path:find("sign-in", 1, true)
        or path:find("oauth", 1, true) or path:find("token", 1, true) or path:find("/auth", 1, true) then
      return
    end
    for _, name in ipairs(req.headers:names()) do
      if mentions_csrf(name:lower()) then
        return
      end
    end
    for _, p in ipairs(request_params(flow)) do
      if p.class ~= "path" and csrf_name(p.name:lower()) then
        return
      end
    end
    -- That there is none shows only in a body read whole.
    if body_mentions_csrf(req) ~= false then
      return
    end
    return {
      detail = method .. " with a session cookie and no anti-forgery token, header or parameter. If the cookie is sent on a cross-site request (SameSite), another site can make this request for a signed-in person.",
    }
  end,
}

-- ---- lead.upload ---------------------------------------------------------------------

-- A Content-Disposition with a field's name and a file's, in either order. A
-- browser sends a backslash in a name as it is, other clients to escape a
-- quote: read either way.
local EITHER = "(?:" .. PIECE .. [[|"[^"\n]*")]]
local FILE_PART = "(" .. EITHER .. "*?" .. GAP .. "name=" .. EITHER .. "*?" .. GAP .. "filename=" .. EITHER .. "*|"
  .. EITHER .. "*?" .. GAP .. "filename=" .. EITHER .. "*?" .. GAP .. "name=" .. EITHER .. "*)"

t.lead{
  id = "lead.upload",
  title = "A file upload",
  weight = 5,
  follow_up = "teapot flows show {flow}",
  run = function(flow)
    local req = flow.request
    local leads = {}
    local parts, head = parts_of(req)
    if parts == nil then
      return
    end
    for m in t.util.re.gmatch(head .. FILE_PART .. ")", parts) do
      local field, file = param(m[1], "name") or "", param(m[1], "filename") or ""
      local ext = (file:match("%.(%a%w?%w?%w?%w?%w?%w?%w?)$") or "none"):lower()
      local point
      if safe_name(field) then
        point = "body:" .. field
      end
      leads[#leads + 1] = {
        detail = "multipart field " .. clean(field, 64) .. " carries a file (extension: " .. clean(ext, 8) .. "). Check which types, names and sizes the server accepts and where the file is served from.",
        point = point,
      }
      if #leads >= 2 then
        break
      end
    end
    return leads
  end,
}

-- ---- lead.verbose-error --------------------------------------------------------------

-- What each pattern says it is; frames and message shapes only, so prose
-- about exceptions never matches. Tried in this order; the first two kinds
-- are database errors (injection is the question), then traces. A path, a
-- message or an argument may be in any charset: `(?-u:...)` takes a byte that
-- is no character too. The limits count characters; those of .NET count bytes,
-- since the other form costs eight times as much on a hostile page. A name in
-- the code may have such bytes too, a code of a database has none.
local ERROR_SHAPES = {
  { kind = "a database error message", re = [[(?i)(you have an error in your sql syntax|ORA-\d{5}:|SQLSTATE\[(?-u:\w+)\]|unclosed quotation mark after|PG::[A-Z](?-u:\w+)Error|psycopg2\.errors\.|sqlite3?\.(operational|programming)error|mysql_fetch|unterminated quoted string at)]] },
  { kind = "a Java stack trace", re = [[(?-u)\bat [\w$.\x80-\xFF]+\([\w$\x80-\xFF]+\.java:\d+\)]] },
  { kind = "a Python traceback", re = [[Traceback \(most recent call last\)|File "(?:[^"\n]|(?-u:[^"\n])){1,200}", line \d+, in (?-u:[\w\x80-\xFF])]] },
  { kind = "a PHP error", re = [[(?i)(fatal error|warning|notice|parse error): (?:[^\n]|(?-u:[^\n])){1,200} in /(?:[^\n]|(?-u:[^\n])){1,200} on line \d+]] },
  { kind = "a .NET stack trace", re = [[(?-u)\bat [\w.<>$\x80-\xFF]+\([^)\n]{0,400}\) in [^\n]{1,400}:line \d+]] },
  { kind = "a framework debug page", re = [[(?i)(werkzeug debugger|whoops, looks like something went wrong|server error in '(?:[^']|(?-u:[^'])){1,60}' application|django(?:.|(?-u:.)){0,40}DEBUG = True)]] },
}

t.lead{
  id = "lead.verbose-error",
  title = "A verbose error message",
  weight = 4,
  follow_up = "teapot flows show {flow}",
  run = function(flow)
    local resp = flow.response
    if resp == nil or not is_textual(resp) then
      return
    end
    local body = body_text(resp)
    if not body then
      return
    end
    body = body:sub(1, 262144)
    local kinds = {}
    for _, s in ipairs(ERROR_SHAPES) do
      if t.util.re.find(s.re, body) then
        kinds[#kinds + 1] = s.kind
      end
    end
    if #kinds == 0 then
      return
    end
    return {
      detail = "the response holds " .. table.concat(kinds, " and ") .. " (status " .. tostring(resp.status) .. "). What the server says about its own failure shows what it runs and what input broke it; no text from the response is quoted here.",
    }
  end,
}

-- ---- lead.graphql-introspection ----------------------------------------------------------

t.lead{
  id = "lead.graphql-introspection",
  title = "A GraphQL endpoint answers introspection",
  weight = 7,
  follow_up = "teapot flows show {flow}",
  run = function(flow)
    local resp = flow.response
    local status = status_of(flow)
    if resp == nil or status == nil or status >= 300 or not is_json(resp) then
      return
    end
    local body = body_text(resp)
    if not body or #body < 16 then
      return
    end
    if body:find('"__schema"', 1, true) and (body:find('"queryType"', 1, true) or body:find('"types"', 1, true)) then
      return {
        detail = "the response is a GraphQL schema (introspection is on): every type, field and argument the server has is listed, including the ones the client never uses.",
      }
    end
  end,
}

-- ---- lead.jwt ------------------------------------------------------------------------

local STANDARD_ALGS = {
  HS256 = true, HS384 = true, HS512 = true, RS256 = true, RS384 = true, RS512 = true,
  ES256 = true, ES384 = true, ES512 = true, PS256 = true, PS384 = true, PS512 = true,
  EdDSA = true, ES256K = true,
}

local KEY_HEADERS = { "jku", "jwk", "x5u", "x5c", "kid" }

-- Claims that say what a token's holder may do, and the values that say it
-- is a lot: an ordinary login answers with role "user", which is no lead.
local AUTHORITY_CLAIMS = {
  admin = true, is_admin = true, isadmin = true, role = true, roles = true, groups = true,
  permissions = true, privileges = true, is_staff = true, is_superuser = true, superuser = true,
}

local PRIVILEGED_WORDS = {
  admin = true, administrator = true, root = true, superuser = true, superadmin = true,
  owner = true, staff = true, moderator = true, manager = true, sysadmin = true,
  ["*"] = true,
}

local function privileged(value)
  local tv = type(value)
  if tv == "boolean" then
    return value
  elseif tv == "number" then
    return value == 1
  elseif tv == "string" then
    local v = value:lower()
    return v == "true" or PRIVILEGED_WORDS[v] == true
  elseif tv == "table" then
    local n = 0
    for _, item in pairs(value) do
      n = n + 1
      if n > 32 then
        return false
      end
      if type(item) == "string" and PRIVILEGED_WORDS[item:lower()] then
        return true
      end
    end
  end
  return false
end

-- The tokens inside `text`, by the one recognizer the Rust side uses
-- (t.util.jwt.find): whatever the token reader accepts or refuses, wherever
-- it stands, no `eyJ` prefix assumed (bn-1u5ys), as written and behind
-- percent, base64 or JSON escapes (bn-h6veh). At most `max` tokens; past
-- that the rest is not read, as before (a lead has no coverage to note).
local function tokens_in(text, max)
  return (t.util.jwt.find(text, { max = max, tries = 256, token = 65536 }))
end

-- What is unusual about a token found by tokens_in, as a list of phrases
-- (names only).
local function judge_token(entry, issued)
  if entry.refused then
    -- bn-1u5ys: a token the shared reader refuses (a key twice: parsers
    -- disagree on which value wins) is itself unusual, and never passed
    -- over without a word: the reader's word and sentence, no token byte.
    return { "the token reader refuses it (" .. entry.refused .. ": " .. entry.said .. ")" }
  end
  local jwt = entry.token
  if type(jwt) ~= "table" then
    return {}
  end
  local out = {}
  local alg = jwt.alg
  if type(alg) == "string" then
    if alg:lower() == "none" then
      out[#out + 1] = "it is unsigned (alg none)"
    elseif not STANDARD_ALGS[alg] then
      out[#out + 1] = "it uses an unusual algorithm (" .. clean(alg, 16) .. ")"
    end
  end
  local header = type(jwt.header) == "table" and jwt.header or {}
  local keys = {}
  for _, k in ipairs(KEY_HEADERS) do
    if header[k] ~= nil then
      keys[#keys + 1] = k
    end
  end
  if #keys > 0 then
    out[#out + 1] = "its header names where to find the key (" .. table.concat(keys, ", ") .. ")"
  end
  if issued and type(jwt.payload) == "table" then
    local claims = {}
    for k, v in pairs(jwt.payload) do
      if type(k) == "string" and AUTHORITY_CLAIMS[k:lower()] and privileged(v) and #claims < 4 then
        claims[#claims + 1] = clean(k, 24)
      end
    end
    table.sort(claims)
    if #claims > 0 then
      out[#out + 1] = "it carries elevated authority claims (" .. table.concat(claims, ", ") .. ")"
    end
  end
  return out
end

t.lead{
  id = "lead.jwt",
  title = "A token with an unusual algorithm, key header or claims",
  weight = 4,
  follow_up = "teapot flows show {flow}",
  run = function(flow)
    local req = flow.request
    local leads = {}
    -- Tokens the client sends (header or cookie): only what is wrong with
    -- the token itself, since every request of a signed-in client has one.
    local auth = req.headers:get("authorization")
    if auth and #auth < 4096 then
      local value = auth:match("^[Bb]earer%s+(.-)%s*$")
      for _, entry in ipairs(value and tokens_in(value, 2) or {}) do
        local why = judge_token(entry, false)
        if #why > 0 then
          leads[#leads + 1] = {
            detail = "the Authorization header holds a token and " .. table.concat(why, "; ") .. ". No part of the token is shown here.",
            point = "header:authorization",
          }
          break
        end
      end
    end
    local cookie = req.headers:get("cookie")
    if cookie and #cookie < 8192 then
      for name, value in cookie:gmatch("([^=;%s]+)=([^;]*)") do
        if #leads >= 3 then
          break
        end
        if safe_name(name) then
          for _, entry in ipairs(tokens_in(value, 2)) do
            local why = judge_token(entry, false)
            if #why > 0 then
              leads[#leads + 1] = {
                detail = "cookie " .. clean(name, 64) .. " holds a token and " .. table.concat(why, "; ") .. ". No part of the token is shown here.",
                point = "cookie:" .. name,
              }
              break
            end
          end
        end
      end
    end
    -- Tokens the server issues: also what it puts in them. The first three.
    local resp = flow.response
    if resp and #leads < 3 and is_textual(resp) then
      local body = body_text(resp)
      if body then
        for _, entry in ipairs(tokens_in(body:sub(1, 262144), 3)) do
          local why = judge_token(entry, true)
          if #why > 0 then
            leads[#leads + 1] = {
              detail = "the response issues a token and " .. table.concat(why, "; ") .. ". No part of the token is shown here.",
            }
            break
          end
        end
      end
    end
    return leads
  end,
}
