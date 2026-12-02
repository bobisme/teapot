-- Passive checks: information disclosure (bn-3cr6).
--
-- Read-only: each check looks at a response teapot already captured and
-- never sends. Version banners are judged once per HOST (scope = "host");
-- everything found in a body is judged per endpoint.
--
-- Everything read from the wire is hostile: bodies are cut to the first
-- 1 MiB, matching is done with t.util.re (linear time, no backtracking),
-- every list of matches is capped, and strings that reach a finding are cut
-- to printable ASCII and a fixed length.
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
--     site's own business. Only html, text, json and xml bodies are read.
--   * a source map reference is "tentative" (the map may not be served); the
--     map itself, with its sources, is "firm".
--   * a directory listing needs the server's "Index of /path" title together
--     with a parent link or a column header; a page that merely starts with
--     "Index of" is not a listing.
--   * a directory listing is judged once per PATH (scope = "path"): the
--     listing and its own sort links (`?C=N;O=D`, ...) are one finding.

local t = require("teapot")
local re = t.util.re

local MAX_BODY = 1048576
local MAX_MATCHES = 200

-- Printable ASCII only, bounded.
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

local function texty(kind)
  return kind == "text/html" or kind == "application/xhtml+xml" or kind == "text/plain"
    or kind:find("json$") ~= nil or kind:find("xml$") ~= nil
end

local function scripty(kind)
  return kind:find("javascript") ~= nil or kind:find("ecmascript") ~= nil or kind == "text/css"
end

-- The response and its body (cut to 1 MiB) when the body is there and
-- `accept(kind)` is true; else nil.
local function read(flow, accept)
  local resp = flow.response
  if not resp then return nil end
  if flow.request.method == "HEAD" then return nil end
  local status = resp.status
  if not status or status == 204 or status == 304 or status < 200 then return nil end
  local kind = kind_of(resp)
  if not accept(kind) then return nil end
  local body = resp.body
  if body == nil or #body == 0 then return nil end
  if #body > MAX_BODY then body = body:sub(1, MAX_BODY) end
  return resp, body, kind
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
    local resp, body = read(flow, texty)
    if not resp then return nil end
    -- The cheap test first: every trace has a line number somewhere.
    if not re.find("(?-u)(?:line [0-9]+|\\.[a-z]{1,6}[:(][0-9]+)", body) then return nil end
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
    if #out == 0 then return nil end
    return out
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

t.check.passive{
  id = "disclosure.internal-ip",
  title = "An internal IP address is shown to users",
  severity = "low",
  confidence = "firm",
  description = "A response contains a private (RFC 1918) or loopback IPv4 address. It tells an attacker how the internal network is laid out and which hosts sit behind this one.",
  remediation = "Keep internal addresses out of responses: strip upstream and debug fields from error pages and API answers, and rewrite redirects to the public host name.",
  run = function(flow)
    local resp, body = read(flow, texty)
    if not resp then return nil end
    if not re.find("(?-u)[0-9]\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}", body) then return nil end
    local seen, found, classes, n = {}, {}, {}, 0
    for m in re.gmatch(IPV4, body) do
      n = n + 1
      if n > MAX_MATCHES then break end
      local ip = m[1]
      if not m[2] then
        local a, b, c, d = ip:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
        local class = a and internal_class(tonumber(a), tonumber(b), tonumber(c), tonumber(d))
        if class and ip ~= flow.request.host and not seen[ip] then
          local before = body:sub(math.max(1, m.start - 9), m.start):lower()
          local versiony = before:find("v$") or before:find("version%s*$") or before:find("ver%.?%s*$")
          if not versiony then
            seen[ip] = true
            classes[class] = true
            if #found < 5 then found[#found + 1] = ip end
          end
        end
      end
    end
    if #found == 0 then return nil end
    local kinds = {}
    for k in pairs(classes) do kinds[#kinds + 1] = k end
    table.sort(kinds)
    local distinct = 0
    for _ in pairs(seen) do distinct = distinct + 1 end
    return {
      point = "response-body:internal-ip",
      detail = {
        kinds = kinds,
        addresses = found,
        distinct = distinct,
        status = resp.status,
        example_path = clean(flow.request.path, 200),
      },
    }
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
    local kind = kind_of(resp)
    local reference
    local header = resp.headers:get("sourcemap") or resp.headers:get("x-sourcemap")
    if header and header:find("%S") then
      reference = { kind = "header", target = header }
    end
    local body = resp.body
    if body and #body > 0 then
      if #body > MAX_BODY then body = body:sub(1, MAX_BODY) end
      -- The map itself.
      local path = (flow.request.path or ""):lower():match("^[^?#]*")
      local mapish = kind:find("json") or kind == "application/octet-stream" or path:find("%.map$")
      if mapish and body:find("^%s*{") then
        if re.find([[(?-u)"version"\s*:\s*3\b]], body) and re.find([[(?-u)"sources"\s*:\s*\[]], body)
          and re.find([[(?-u)"mappings"\s*:\s*"]], body) then
          local content = re.find([[(?-u)"sourcesContent"\s*:\s*\[\s*"]], body) ~= nil
          return {
            point = "response-body:source-map",
            severity = content and "medium" or "low",
            detail = {
              kind = "file",
              has_sources_content = content,
              example_path = clean(flow.request.path, 200),
            },
          }
        end
      end
      -- A directive near the end of a script or stylesheet.
      if scripty(kind) then
        local tail = body:sub(-4096)
        local last
        for m in re.gmatch(SOURCE_MAP_DIRECTIVE, tail) do last = m[1] end
        if last then reference = { kind = last:find("^data:") and "inline" or "reference", target = last } end
      end
    end
    if not reference then return nil end
    local inline = reference.kind == "inline"
    return {
      point = "response-body:source-map",
      confidence = inline and "firm" or "tentative",
      severity = inline and "low" or "info",
      detail = {
        kind = reference.kind,
        target = inline and "data: URL" or clean(reference.target:match("^[^?#]*"), 200),
        example_path = clean(flow.request.path, 200),
      },
    }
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
    local resp, body = read(flow, function(k) return k == "text/html" or k == "application/xhtml+xml" end)
    if not resp or resp.status < 200 or resp.status > 299 then return nil end
    local server
    if re.find([[(?is)<title>\s*Index of /[^<]{0,300}</title>]], body) then
      if re.find([[(?i)Parent Directory]], body) or re.find([=[(?i)href\s*=\s*["']\.\./?["']]=], body)
        or re.find([[(?i)Last modified]], body) then
        server = "apache-or-nginx"
      end
    elseif re.find([[(?is)<title>\s*Directory listing for /[^<]{0,300}</title>]], body) then
      server = "python"
    elseif re.find([[(?s)<title>\s*listing directory /[^<]{0,300}</title>]], body) then
      -- Node serve-index (bn-35jk): its lower case title is its own.
      server = "node-serve-index"
    elseif re.find([[(?is)<title>\s*[A-Za-z0-9._-]{1,100}(?::[0-9]{1,5})? - /[^<]{0,300}</title>]], body)
      and re.find([[(?is)<h1>[^<]{1,300}</h1>\s*<hr>\s*<pre>]], body) then
      -- IIS: "<host> - /dir/" as title and heading, the listing in <pre>.
      server = "iis"
    elseif re.find([=[\[To Parent Directory\]]=], body) then
      server = "iis"
    end
    if not server then return nil end
    return {
      -- A property of the directory, not of the query (bn-1hr5).
      scope = "path",
      point = "response-body:directory-listing",
      detail = {
        server = server,
        example_path = clean(flow.request.path, 200),
      },
    }
  end,
}
