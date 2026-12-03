-- Passive checks: CORS policy (bn-3j26).
--
-- Read-only: each check looks at a response teapot already captured and
-- never sends. Judged per ENDPOINT (scope = "endpoint"): a CORS policy can
-- differ from route to route.
--
-- What a passive check can and cannot know. It sees one response to one
-- request, with whatever Origin that request happened to carry. It cannot
-- tell a server that reflects ANY origin from one that echoes an allowlisted
-- partner, and it cannot know what a browser would do with a response it
-- never sent. So:
--   * `null` with credentials and `*` with credentials are judged from the
--     headers alone (the header is the fault, whatever the request said).
--   * Origin reflection is reported only after the SAME endpoint has echoed
--     two DIFFERENT cross-site origins with credentials (remembered in
--     t.store, at most four per endpoint). One echo is an allowlist as often
--     as not and stays silent. A definitive test needs an active probe
--     (bn-3vn4: a request with an Origin of teapot's choosing).
--   * the broad-policy check is a "tentative" hint.
--
-- When a check does NOT fire:
--   * an origin on the same site as the request's host (same host, or the
--     same last two labels) is never "cross-site": the usual SPA and API
--     pair stays silent.
--   * `*` without Access-Control-Allow-Credentials: true is a public
--     resource, not a finding.
--   * null without credentials is not reported.

local t = require("teapot")

local function clean(s, max)
  if s == nil then return nil end
  s = s:gsub("[^ -~]", "?")
  return s:sub(1, max or 200)
end

local function credentials(resp)
  local v = resp.headers:get("access-control-allow-credentials")
  return v ~= nil and v:lower():match("^%s*(.-)%s*$") == "true"
end

local function acao(resp)
  local v = resp.headers:get("access-control-allow-origin")
  if v == nil then return nil end
  return (v:match("^%s*(.-)%s*$"))
end

-- The host part of an origin ("https://a.example:8443" -> "a.example").
local function origin_host(origin)
  return origin:lower():match("^%a[%w+.%-]*://([^/:%[]+)")
end

local function is_ip(host)
  return host:find("^%d+%.%d+%.%d+%.%d+$") ~= nil
end

-- Whether `origin` is on the same site as the request's host.
local function same_site(origin, request_host)
  local oh = origin_host(origin)
  if not oh then return false end
  local rh = request_host:lower()
  if oh == rh then return true end
  if is_ip(oh) or is_ip(rh) then return false end
  local function site(h)
    local a, b = h:match("([^.]+)%.([^.]+)$")
    if a then return a .. "." .. b end
    return h
  end
  return site(oh) == site(rh)
end

local function report(flow, resp, problem, extra)
  local detail = {
    problem = problem,
    allow_origin = clean(acao(resp), 200),
    allow_credentials = credentials(resp),
    example_path = clean(flow.request.path, 200),
    method = clean(flow.request.method, 16),
  }
  if extra then
    for k, v in pairs(extra) do detail[k] = v end
  end
  return {
    point = "response-header:access-control-allow-origin",
    detail = detail,
  }
end

t.check.passive{
  id = "cors.wildcard-credentials",
  title = "CORS allows any origin with credentials (*)",
  severity = "low",
  confidence = "firm",
  description = "The response sends Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true. Browsers refuse that combination, so it is not exploitable as it stands, but it shows the policy was written to allow every site with cookies; a developer who then 'fixes' it by echoing the Origin header opens the resource to every site.",
  remediation = "Allow credentials only for an explicit allowlist of origins, and send * only for public resources without credentials.",
  run = function(flow)
    local resp = flow.response
    if not resp or acao(resp) ~= "*" or not credentials(resp) then return nil end
    return report(flow, resp, "wildcard origin with credentials")
  end,
}

t.check.passive{
  id = "cors.null-origin",
  title = "CORS allows the null origin with credentials",
  severity = "high",
  confidence = "firm",
  description = "The response sends Access-Control-Allow-Origin: null with Access-Control-Allow-Credentials: true. Any site can make a browser send the null origin (from a sandboxed iframe or a data: URL), so any site can read this response with the visitor's cookies.",
  remediation = "Never allow the null origin; allow credentials for an explicit allowlist of real origins only.",
  run = function(flow)
    local resp = flow.response
    if not resp or acao(resp) ~= "null" or not credentials(resp) then return nil end
    return report(flow, resp, "null origin with credentials")
  end,
}

-- The distinct cross-site origins this endpoint has echoed, kept in t.store.
local function remember(flow, origin)
  -- A digest of the whole endpoint identity, never a truncation of it.
  local okh, digest = pcall(
    t.util.sha256,
    ("%s\0%s\0%s"):format(flow.request.host, tostring(flow.request.port), flow.request.path or "/")
  )
  if not okh or type(digest) ~= "string" then return nil end
  local key = "cors-v2:" .. digest
  local ok, seen = pcall(t.store.get, key)
  -- A store that cannot be read says nothing about what was echoed before.
  if not ok then return nil end
  if type(seen) ~= "table" then seen = {} end
  for _, o in ipairs(seen) do
    if o == origin then return #seen end
  end
  if #seen < 4 then
    seen[#seen + 1] = origin
    if not pcall(t.store.set, key, seen) then return nil end
  end
  return #seen
end

t.check.passive{
  id = "cors.origin-reflection",
  title = "CORS reflects different origins with credentials",
  severity = "high",
  confidence = "firm",
  description = "This endpoint answered two different cross-site Origin headers by echoing each into Access-Control-Allow-Origin with Access-Control-Allow-Credentials: true. A server that does that lets any site read the response with the visitor's cookies. (Two partners on an allowlist would look the same: confirm with an active probe of an origin that cannot be on any list.)",
  remediation = "Compare the Origin header against an explicit allowlist and echo it only on a match; never reflect it unchecked.",
  run = function(flow)
    local resp = flow.response
    if not resp then return nil end
    local origin = flow.request.headers:get("origin")
    local allowed = acao(resp)
    if not origin or not allowed or origin ~= allowed then return nil end
    if allowed == "*" or allowed == "null" or not credentials(resp) then return nil end
    if same_site(origin, flow.request.host) then return nil end
    local count = remember(flow, origin)
    if count == nil then
      -- The memory of earlier origins is unavailable: coverage, no verdict.
      local view = require("completeness").view(nil)
      view:note("store-unavailable")
      return view:finish(nil)
    end
    if count < 2 then return nil end
    return report(flow, resp, "different cross-site origins echoed with credentials")
  end,
}

local WRITE_METHODS = { put = true, delete = true, patch = true }

t.check.passive{
  id = "cors.broad-policy",
  title = "CORS allows every method or header to other sites",
  severity = "low",
  confidence = "tentative",
  description = "The response allows another site to use state-changing methods (PUT, DELETE, PATCH) or every method or header (*), beyond what a cross-origin API normally needs. Judged from the response as captured: a definitive test needs an active probe.",
  remediation = "List only the methods and headers the cross-origin client really uses.",
  run = function(flow)
    local resp = flow.response
    if not resp then return nil end
    local origin = acao(resp)
    if not origin or origin == "" then return nil end
    if origin ~= "*" and origin ~= "null" and same_site(origin, flow.request.host) then return nil end
    local broad = {}
    local methods = resp.headers:get("access-control-allow-methods")
    if methods then
      for m in methods:gmatch("[^,%s]+") do
        local lower = m:lower()
        if lower == "*" or WRITE_METHODS[lower] then broad[#broad + 1] = clean(m, 16) end
      end
    end
    local headers = resp.headers:get("access-control-allow-headers")
    local star_headers = headers ~= nil and headers:find("^%s*%*%s*$") ~= nil
    if #broad == 0 and not (star_headers and credentials(resp)) then return nil end
    return report(flow, resp, "broad CORS methods or headers", {
      methods = broad,
      all_headers = star_headers,
    })
  end,
}
