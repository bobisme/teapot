-- Passive checks: information disclosure (bn-3cr6).
--
-- Read-only: each check looks at a response teapot already captured and
-- never sends. Version banners are judged once per HOST (scope = "host");
-- everything found in a body is judged per endpoint.
--
-- Everything read from the wire is hostile: bodies are cut to the first
-- 1 MiB, matching is done with t.util.re (linear time, no backtracking),
-- every list of matches is capped, and strings that reach a finding are cut
-- to printable ASCII and a fixed length. A cut, a cap reached or a body the
-- engine did not hand over is coverage (completeness.lua): never a finding,
-- never a clean pass.
--
-- When a check does NOT fire (the rules that keep this pack quiet):
--   * banners need a dotted version number: `Server: nginx` names a product,
--     it does not say which release to look up.
--   * a stack trace needs real frames (two Java, Node, PHP or Ruby frames, a
--     Python traceback with a File line, a .NET frame with a file and line,
--     a Go goroutine dump). The words NullPointerException or Traceback in
--     prose are not a trace. On a 2xx page the finding is "tentative" (it
--     may be documentation); on an error status it is "firm".
--   * an internal address needs four numbers each 0-255, not part of a
--     longer dotted number, and not written as a version (`v10.1.2.3`,
--     `version 10.1.2.3`); the address of the request's own host is the
--     site's own business; so is the address of the client when the page
--     labels it so ("Your IP address is", remote_addr, lastLoginIp, "by
--     ::ffff:...") or the client sent it in X-Forwarded-For (bn-g3fx). A
--     server address (SERVER_ADDR) still counts. Only html, text, json and
--     xml bodies are read.
--   * a source map reference is "tentative" (the map may not be served); the
--     map itself, with its sources, is "firm".
--   * a directory listing needs the server's "Index of /path" title together
--     with a parent link or a column header; a page that merely starts with
--     "Index of" is not a listing.
--   * a directory listing is judged once per PATH (scope = "path"): the
--     listing and its own sort links (`?C=N;O=D`, ...) are one finding.

local t = require("teapot")
local complete = require("completeness")
local media_type = require("media-type")
local re = t.util.re

local MAX_BODY = 1048576
local MAX_MATCHES = 200
-- Address-shaped strings read in one body (a CPU bound), and the private or
-- loopback candidates judged among them (bn-g3fx). A public address costs
-- only the first, so a page full of them cannot hide an internal one.
local MAX_SCAN = 20000
local MAX_CANDIDATES = 2000

-- Printable ASCII only, bounded.
local function clean(s, max)
  if s == nil then return nil end
  s = tostring(s):gsub("[^ -~]", "?")
  return s:sub(1, max or 200)
end

local function texty(kind, html)
  return html or kind == "text/plain" or kind:find("json$") ~= nil or kind:find("xml$") ~= nil
end

local function page(_, html)
  return html
end

local function scripty(kind)
  return kind:find("javascript") ~= nil or kind:find("ecmascript") ~= nil or kind == "text/css"
end

-- The response, its body (cut to 1 MiB) and the completeness view of what
-- this read could see (an engine cut or this cut is coverage, never a
-- finding and never a clean pass) when the body is there and `accept(kind,
-- html)` is true: what the body is, and whether a browser may render it. A
-- body that exists but is not here, or an empty one the engine cut, gives no
-- body and a view that says so (`body-unread`, `body-cut-by-engine`); a
-- response not judged at all gives nil.
local function read(flow, accept)
  local resp = flow.response
  if not resp then return nil end
  if flow.request.method == "HEAD" then return nil end
  local status = resp.status
  if not status or status == 204 or status == 304 or status < 200 then return nil end
  local types = resp.headers:get_all("content-type")
  if not accept(media_type.of(types), media_type.html(types)) then return nil end
  local body = resp.body
  if body == nil then
    if complete.unread(resp) then return resp, nil, complete.view(resp) end
    return nil
  end
  local view = complete.view(resp)
  if #body == 0 then
    -- Empty and complete is a clean nothing; empty because the engine cut
    -- it (an interrupted answer) is coverage (`body-cut-by-engine`).
    if view:complete() then return nil end
    return resp, nil, view
  end
  body = view:cut(body, MAX_BODY)
  return resp, body, view
end

-- How many matches of `pattern` the body holds (up to `cap`), and the first.
local function count(pattern, body, cap)
  local n, first = 0, nil
  for m in re.gmatch(pattern, body) do
    n = n + 1
    if n == 1 then first = m[0] end
    if n >= cap then break end
  end
  return n, first
end

-- Version banners ----------------------------------------------------------

local function banner(flow, header, problem)
  local resp = flow.response
  if not resp then return nil end
  local value = resp.headers:get(header)
  if not value or not value:find("%d+%.%d+") then return nil end
  return {
    scope = "host",
    point = "response-header:" .. header,
    detail = {
      header = header,
      value = clean(value, 120),
      problem = problem,
      host = clean(flow.request.host, 255),
    },
  }
end

t.check.passive{
  id = "disclosure.server-banner",
  title = "The Server header shows a software version",
  severity = "low",
  confidence = "firm",
  description = "The Server response header names the web server and its version. It tells an attacker exactly which known flaws to try, and costs the site nothing to leave out.",
  remediation = "Configure the web server to send the product name only, or no Server header (nginx: server_tokens off; Apache: ServerTokens Prod).",
  run = function(flow)
    return banner(flow, "server", "version in the Server header")
  end,
}

t.check.passive{
  id = "disclosure.x-powered-by",
  title = "The X-Powered-By header shows a framework version",
  severity = "low",
  confidence = "firm",
  description = "The X-Powered-By response header names the language or framework and its version, which tells an attacker which known flaws to try.",
  remediation = "Remove the X-Powered-By header (PHP: expose_php = Off; Express: app.disable('x-powered-by')).",
  run = function(flow)
    return banner(flow, "x-powered-by", "version in X-Powered-By")
  end,
}

t.check.passive{
  id = "disclosure.aspnet-version",
  title = "An ASP.NET version header is sent",
  severity = "low",
  confidence = "firm",
  description = "X-AspNet-Version or X-AspNetMvc-Version tells a client exactly which framework release runs the site.",
  remediation = "Remove the header (web.config: enableVersionHeader=\"false\" under httpRuntime, and MvcHandler.DisableMvcResponseHeader = true).",
  run = function(flow)
    return banner(flow, "x-aspnet-version", "version in X-AspNet-Version")
      or banner(flow, "x-aspnetmvc-version", "version in X-AspNetMvc-Version")
  end,
}

-- Stack traces --------------------------------------------------------------

-- Each language: how many frames it takes, a pattern for one frame.
-- A frame starts after white space, an escaped tab or newline, the start of
-- the text, or `;` or `>`: an HTML error page (Express's default) writes
-- `&nbsp; &nbsp;at Layer.handle (...)`, so `at` follows `;` (bn-35jk).
local TRACES = {
  { name = "java", need = 2,
    frame = [[(?-u)(?:\s|\\[tn]|^|[;>])at [A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z0-9_$<>]+)+\((?:[A-Za-z0-9_$]+\.(?:java|kt|scala|groovy):[0-9]+|Native Method|Unknown Source)\)]] },
  { name = "dotnet", need = 1,
    frame = [[(?-u)(?:\s|\\[tn]|^|[;>])at [A-Za-z_][A-Za-z0-9_.<>`+]*\([^)\n]{0,200}\) in [^\n]{1,200}:line [0-9]+]] },
  { name = "node", need = 2,
    -- `at /path/file.js:1:2` (no function name, no parentheses; first, so a
    -- name part cannot swallow it and the frame after it) and
    -- `at fn (/path/file.js:1:2)`.
    frame = [[(?-u)(?:\s|\\[tn]|^|[;>])at (?:(?:/|[A-Za-z]:\\|file:|node:)[^\s()<>]{1,200}\.[A-Za-z0-9]{1,6}:[0-9]+:[0-9]+|[^\n()]{1,100} \((?:/|[A-Za-z]:\\|file:|node:)[^)\n]{1,200}\))]] },
  { name = "php", need = 2,
    frame = [[(?-u)#[0-9]+ [^\n]{1,200}\.php\([0-9]+\): ]] },
  { name = "ruby", need = 2,
    frame = [[(?-u)[A-Za-z0-9_/.-]{1,200}\.rb:[0-9]+:in [`'][^'\n]{1,100}']] },
  { name = "go", need = 1,
    frame = [[(?-u)\.go:[0-9]+ \+0x[0-9a-f]+]] },
}

local PY_HEADER = [[(?-u)Traceback \(most recent call last\):]]
local PY_FILE = [[(?-u)File \\?"[^"\n]{1,200}\\?", line [0-9]+]]
local PHP_FATAL = [[(?-u)(?:Fatal error|Parse error|Warning|Notice|Uncaught [A-Za-z\\]+)[^\n]{0,300} in [^\n]{1,200}\.php(?: on line |:)[0-9]+]]
local GO_HEADER = [[(?-u)goroutine [0-9]+ \[]]

t.check.passive{
  id = "disclosure.stack-trace",
  title = "A stack trace is shown to users",
  severity = "low",
  confidence = "firm",
  description = "A response shows a stack trace or a language error with file names and line numbers. It tells an attacker which framework, libraries and paths the server runs, and which input broke it.",
  remediation = "Show users a generic error page with a correlation id and log the trace on the server; turn off debug and development error pages in production.",
  run = function(flow)
    local resp, body, view = read(flow, texty)
    if not body then return view and view:finish(nil) end
    -- The cheap test first: every trace has a line number somewhere.
    if not re.find("(?-u)(?:line [0-9]+|\\.[a-z]{1,6}[:(][0-9]+)", body) then
      return view:finish(nil)
    end
    local out = {}
    local function add(language, frames, first)
      out[#out + 1] = {
        point = "response-body:" .. language,
        confidence = resp.status >= 400 and "firm" or "tentative",
        detail = {
          language = language,
          frames = frames,
          first = clean(first, 200),
          status = resp.status,
          example_path = clean(flow.request.path, 200),
        },
      }
    end
    for _, tr in ipairs(TRACES) do
      local n, first = count(tr.frame, body, 50)
      if n >= tr.need then add(tr.name, n, first) end
    end
    local function have(language)
      for _, r in ipairs(out) do
        if r.detail.language == language then return true end
      end
      return false
    end
    if re.find(PY_HEADER, body) then
      local n, first = count(PY_FILE, body, 50)
      if n >= 1 then add("python", n, first) end
    end
    if not have("php") and re.find("(?-u)\\.php", body) then
      local n, first = count(PHP_FATAL, body, 50)
      if n >= 1 then add("php", n, first) end
    end
    if not have("go") and re.find(GO_HEADER, body) then
      add("go", 1, "goroutine dump")
    end
    if #out == 0 then return view:finish(nil) end
    return view:attach(out)
  end,
}

-- Internal IP addresses -----------------------------------------------------

local IPV4 = [[(?-u)(?:^|[^0-9.])((?:[0-9]{1,3}\.){3}[0-9]{1,3})([0-9]|\.[0-9])?]]

-- "rfc1918", "loopback" or nil for the four numbers of an address.
local function internal_class(a, b, c, d)
  if a > 255 or b > 255 or c > 255 or d > 255 then return nil end
  if a == 10 then return "rfc1918" end
  if a == 172 and b >= 16 and b <= 31 then return "rfc1918" end
  if a == 192 and b == 168 then return "rfc1918" end
  if a == 127 then return "loopback" end
  return nil
end

-- What marks an address as the CLIENT's own (bn-g3fx): an app that echoes the
-- visitor's address back tells the visitor nothing new. Only a STRUCTURE
-- right before the address counts, never a word somewhere in a window:
--   * a fixed phrase that ends at the address: "Your IP address is 1.2.3.4",
--     "Your IP: 1.2.3.4", "Blocked illegal activity by ::ffff:1.2.3.4";
--   * a field key, then `:` or `=` (quotes allowed), then the address:
--     `"visitor_ip": "1.2.3.4"`, `client_ip=1.2.3.4`, `remote_addr: 1.2.3.4`,
--     `lastLoginIp`, `X-Forwarded-For: 1.2.3.4`.
-- Bare words (`visitor`, `client`, `host`, "connecting from") never suppress:
-- "visitor routed through backend 10.9.8.7" is a disclosure.
local CLIENT_PHRASES = {
  "your%s+ip%s+address%s+is", "your%s+ip%s+address", "your%s+ip%s+is", "your%s+ip", "your%s+address%s+is",
  "your%s+current%s+ip", "your%s+client%s+ip", "illegal%s+activity%s+by",
}
local CLIENT_KEYS = {
  "visitor[_%-%s]?ip", "visitor[_%-%s]?addr[a-z]*", "client[_%-%s]?ip", "client[_%-%s]?addr[a-z]*",
  "remote[_%-%s]?addr[a-z]*", "remote[_%-%s]?ip", "remote[_%-%s]?host", "last[_%-%s]?login[_%-%s]?ip",
  "x%-forwarded%-for", "x%-real%-ip", "true%-client%-ip",
}
local LABEL_WINDOW = 48

local function client_labelled(body, start)
  local before = body:sub(math.max(1, start - LABEL_WINDOW), start):lower()
  -- A label belongs to its own field: cut at the last list or line break.
  before = before:match("[^,;\n\r{}%[%]]*$")
  -- An IPv4-mapped IPv6 prefix is part of the address.
  before = before:gsub("::ffff:$", "")
  -- Every label holds one of these letters-in-a-row: most addresses stop here
  -- (the check's instruction budget is spent on the few that do not).
  if not (before:find("ip", 1, true) or before:find("addr", 1, true) or before:find("host", 1, true)
      or before:find("for", 1, true) or before:find("activity", 1, true)) then
    return false
  end
  for _, phrase in ipairs(CLIENT_PHRASES) do
    if before:find("%f[%w_]" .. phrase .. "[%s:=\"'>]+$") then return true end
  end
  for _, key in ipairs(CLIENT_KEYS) do
    if before:find("%f[%w_]" .. key .. "[\"']?%s*[:=]%s*[\"'>]*%s*$") then return true end
    -- phpinfo's table: the key alone in a cell, the address in the next.
    if before:find("%f[%w_]" .. key .. "%s*</t[dh]>%s*<t[dh][^>]*>%s*$") then return true end
  end
  return false
end

-- An address token of a forwarding header, normalised to dotted IPv4, or
-- nil: strips `for=`, quotes, brackets, a port and an IPv4-mapped IPv6 prefix.
local function address_token(tok)
  tok = tok:gsub("^[Ff][Oo][Rr]=", ""):gsub('^"(.*)"$', "%1"):gsub("^%[(.-)%](.*)$", "%1")
  tok = tok:gsub("^[:]*[Ff][Ff][Ff][Ff]:", "")
  tok = tok:gsub(":%d+$", "")
  -- Each octet is one to three digits and at most 255 before any number
  -- is made of it: a hostile header never raises.
  local a, b, c, d = tok:match("^(%d%d?%d?)%.(%d%d?%d?)%.(%d%d?%d?)%.(%d%d?%d?)$")
  if not a then return nil end
  if tonumber(a) > 255 or tonumber(b) > 255 or tonumber(c) > 255 or tonumber(d) > 255 then
    return nil
  end
  return ("%d.%d.%d.%d"):format(tonumber(a), tonumber(b), tonumber(c), tonumber(d))
end

-- Did the request itself send `ip` in a forwarding header? Whole addresses
-- are compared, never substrings (10.0.0.10 does not hide 10.0.0.1).
-- Three answers: true (sent), false (not sent), nil (INCOMPLETE: more than 64
-- tokens, the rest unread, so the address may be among them).
local function sent_by_client(flow, ip)
  local want = address_token(ip)
  if not want then return false end
  local looked = 0
  for _, h in ipairs({ "x-forwarded-for", "x-real-ip", "forwarded", "client-ip", "x-client-ip", "true-client-ip" }) do
    for _, v in ipairs(flow.request.headers:get_all(h)) do
      for tok in v:gmatch("[^,;%s]+") do
        looked = looked + 1
        if looked > 64 then return nil end
        if address_token(tok) == want then return true end
      end
    end
  end
  return false
end

t.check.passive{
  id = "disclosure.internal-ip",
  title = "An internal IP address is shown to users",
  severity = "low",
  confidence = "firm",
  description = "A response contains a private (RFC 1918) or loopback IPv4 address. It tells an attacker how the internal network is laid out and which hosts sit behind this one.",
  remediation = "Keep internal addresses out of responses: strip upstream and debug fields from error pages and API answers, and rewrite redirects to the public host name.",
  run = function(flow)
    -- The view is complete only if the engine gave the whole body, this read
    -- did not cut it and neither scan bound was reached (completeness.lua).
    local resp, body, view = read(flow, texty)
    if not body then return view and view:finish(nil) end
    if not re.find("(?-u)[0-9]\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}", body) then
      return view:finish(nil)
    end
    local seen, found, classes, n = {}, {}, {}, 0
    -- Matches that are skipped as the client's own or as versions have their
    -- own budgets, apart from the one for judged matches (bn-g3fx): a page
    -- full of client-labelled addresses must not use up the room an upstream
    -- address needs. Past the suppression budget a client's own address is
    -- still never server evidence: it is coverage (`suppression-bound`), and
    -- the scan goes on for the addresses that are not the client's.
    local scanned, candidates, suppressed = 0, 0, 0
    for m in re.gmatch(IPV4, body) do
      scanned = scanned + 1
      if scanned > MAX_SCAN then
        view:note("scan-bound")
        break
      end
      local ip = m[1]
      if not m[2] then
        local a, b, c, d = ip:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
        local class = a and internal_class(tonumber(a), tonumber(b), tonumber(c), tonumber(d))
        -- A dot right behind it may be the start of a fifth number.
        local stop = body:sub(m.stop + 1, m.stop + 1) == "." and m.stop + 1 or m.stop
        if class and ip ~= flow.request.host and not seen[ip] and not view:at_cut(stop) then
          candidates = candidates + 1
          if candidates > MAX_CANDIDATES then
            view:note("candidate-bound")
            break
          end
          local before = body:sub(math.max(1, m.start - 9), m.start):lower()
          local versiony = before:find("%f[%w_]v$") or before:find("%f[%w_]version[%s:]+$") or before:find("%f[%w_]ver[%.%s]+$")
          -- The client's own address, as labelled in the text or as it sent it.
          local own = false
          local unsure = false
          if not versiony then
            own = client_labelled(body, m.start)
            if not own then
              local sent = sent_by_client(flow, ip)
              if sent == nil then
                -- Unread forwarding tokens may hold it: no verdict on it.
                unsure = true
                view:note("forward-token-cap")
              else
                own = sent
              end
            end
          end
          if own and not unsure then
            if suppressed < MAX_MATCHES then
              suppressed = suppressed + 1
            elseif suppressed == MAX_MATCHES then
              suppressed = suppressed + 1
              view:note("suppression-bound")
            end
          end
          if not versiony and not own and not unsure then
            n = n + 1
            if n > MAX_MATCHES then
              -- More distinct addresses than are kept: the rest of the body
              -- was not judged, which is coverage beside the report.
              view:note("match-cap")
              break
            end
            seen[ip] = true
            classes[class] = true
            if #found < 5 then found[#found + 1] = ip end
          end
        end
      end
    end
    if #found == 0 then
      -- Nothing found: an all-clear only from a complete view.
      return view:finish(nil)
    end
    local kinds = {}
    for k in pairs(classes) do kinds[#kinds + 1] = k end
    table.sort(kinds)
    local distinct = 0
    for _ in pairs(seen) do distinct = distinct + 1 end
    -- An address that was found is proven from what was read (a cut elsewhere
    -- cannot make it less true); the cut is recorded as coverage beside it.
    return view:attach({
      point = "response-body:internal-ip",
      detail = {
        kinds = kinds,
        addresses = found,
        distinct = distinct,
        status = resp.status,
        example_path = clean(flow.request.path, 200),
      },
    })
  end,
}

-- Source maps ---------------------------------------------------------------

local SOURCE_MAP_DIRECTIVE = [[(?-u)(?://|/\*)[#@] ?sourceMappingURL=[ \t]*([^\s*]{1,300})]]

t.check.passive{
  id = "disclosure.source-map",
  title = "A source map is referenced or served",
  severity = "low",
  confidence = "firm",
  description = "A script names its source map, or the source map itself is served. A source map rebuilds the original source code (often with comments, routes and keys) from a minified script, which hands an attacker the application's logic.",
  remediation = "Do not publish source maps to production, or serve them only to authenticated developers; remove sourceMappingURL comments and the SourceMap header from production builds.",
  run = function(flow)
    local resp = flow.response
    if not resp or resp.status == nil or resp.status < 200 or resp.status > 299 then return nil end
    local kind = media_type.of(resp.headers:get_all("content-type"))
    local reference
    local header = resp.headers:get("sourcemap") or resp.headers:get("x-sourcemap")
    if header and header:find("%S") then
      reference = { kind = "header", target = header }
    end
    local path = (flow.request.path or ""):lower():match("^[^?#]*")
    local mapish = kind:find("json") or kind == "application/octet-stream" or path:find("%.map$")
    -- Only a body this check reads (a map, a script, a stylesheet) is part of
    -- its view: an image cut or not read by the engine hides nothing here.
    local reads = mapish or scripty(kind)
    local view = complete.view(reads and resp or nil)
    local body = resp.body
    if reads and body and #body > 0 then
      body = view:cut(body, MAX_BODY)
      -- The map itself.
      if mapish and body:find("^%s*{") then
        local _, version = re.find([[(?-u)"version"\s*:\s*3\b]], body)
        if version and re.find([[(?-u)"sources"\s*:\s*\[]], body)
          and re.find([[(?-u)"mappings"\s*:\s*"]], body) and not view:at_cut(version) then
          local content = re.find([[(?-u)"sourcesContent"\s*:\s*\[\s*"]], body) ~= nil
          return view:attach({
            point = "response-body:source-map",
            severity = content and "medium" or "low",
            detail = {
              kind = "file",
              has_sources_content = content,
              example_path = clean(flow.request.path, 200),
            },
          })
        end
      end
      -- A directive near the end of a script or stylesheet.
      if scripty(kind) then
        local tail = body:sub(-4096)
        local last
        for m in re.gmatch(SOURCE_MAP_DIRECTIVE, tail) do
          if not view:at_cut(#body - #tail + m.stop) then last = m[1] end
        end
        if last then reference = { kind = last:find("^data:") and "inline" or "reference", target = last } end
      end
    end
    if not reference then return view:finish(nil) end
    local inline = reference.kind == "inline"
    return view:attach({
      point = "response-body:source-map",
      confidence = inline and "firm" or "tentative",
      severity = inline and "low" or "info",
      detail = {
        kind = reference.kind,
        target = inline and "data: URL" or clean(reference.target:match("^[^?#]*"), 200),
        example_path = clean(flow.request.path, 200),
      },
    })
  end,
}

-- Directory listings --------------------------------------------------------

t.check.passive{
  id = "disclosure.directory-listing",
  title = "A directory listing is shown",
  severity = "low",
  confidence = "firm",
  description = "The server answered with an automatic directory listing (\"Index of /path\", \"listing directory /path\", \"host - /path\"), which names every file in the directory, including backups, exports and files nobody links to.",
  remediation = "Turn directory indexing off (Apache: Options -Indexes; nginx: autoindex off; IIS: Directory Browsing disabled) and serve an index page or a 403.",
  run = function(flow)
    local status = flow.response and flow.response.status
    if not status or status < 200 or status > 299 then return nil end
    local _, body, view = read(flow, page)
    if not body then return view and view:finish(nil) end
    -- A directory may be named in any charset: `[^<]` is a character, and
    -- `(?-u:[^<])` a byte that is none.
    local server
    if re.find([[(?is)<title>\s*Index of /(?:[^<]|(?-u:[^<])){0,300}</title>]], body) then
      if re.find([[(?i)Parent Directory]], body) or re.find([=[(?i)href\s*=\s*["']\.\./?["']]=], body)
        or re.find([[(?i)Last modified]], body) then
        server = "apache-or-nginx"
      end
    elseif re.find([[(?is)<title>\s*Directory listing for /(?:[^<]|(?-u:[^<])){0,300}</title>]], body) then
      server = "python"
    elseif re.find([[(?s)<title>\s*listing directory /(?:[^<]|(?-u:[^<])){0,300}</title>]], body) then
      -- Node serve-index (bn-35jk): its lower case title is its own.
      server = "node-serve-index"
    elseif re.find([[(?is)<title>\s*[A-Za-z0-9._-]{1,100}(?::[0-9]{1,5})? - /(?:[^<]|(?-u:[^<])){0,300}</title>]], body)
      and re.find([[(?is)<h1>(?:[^<]|(?-u:[^<])){1,300}</h1>\s*<hr>\s*<pre>]], body) then
      -- IIS: "<host> - /dir/" as title and heading, the listing in <pre>.
      server = "iis"
    elseif re.find([=[\[To Parent Directory\]]=], body) then
      server = "iis"
    end
    if not server then return view:finish(nil) end
    return view:attach({
      -- A property of the directory, not of the query (bn-1hr5).
      scope = "path",
      point = "response-body:directory-listing",
      detail = {
        server = server,
        example_path = clean(flow.request.path, 200),
      },
    })
  end,
}
