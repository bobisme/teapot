-- Passive checks: security response headers (bn-3j26).
--
-- Read-only: each check looks at a response teapot already captured and
-- never sends. Every check is judged once per HOST (scope = "host": the
-- finding's fingerprint is the host's root shape plus the header), so a site
-- that lacks a header on every page is one finding, not one per page.
--
-- When a check does NOT fire (the rules that keep this pack quiet):
--   * the response is not a document: only 2xx answers (not 204, 205, 206)
--     to GET or POST whose content type is text/html or
--     application/xhtml+xml, with a body, and not an attachment. A redirect,
--     a 304, a script, an image, JSON or an error page is never judged.
--   * Strict-Transport-Security is judged on https responses only: over
--     plain http a browser ignores it.
--   * framing protection is `X-Frame-Options: DENY|SAMEORIGIN` OR a CSP
--     `frame-ancestors` other than `*`; either one is enough.
--   * a CSP is weak only when EVERY enforcing policy is weak for scripts; a
--     policy with no script-src and no default-src is not judged (policies
--     that only set frame-ancestors are common and fine). 'unsafe-inline' is
--     not weak next to a nonce, a hash or 'strict-dynamic' (browsers then
--     ignore it).
--   * Referrer-Policy is not missing when the page sets it with a <meta>.
--
-- Severities are low or info on purpose: a missing header is hardening, not
-- a vulnerability on its own. Confidence is "firm" everywhere: the header
-- is there or it is not, in the response as captured.

local t = require("teapot")
local complete = require("completeness")

local MAX_VALUE = 300
-- 180 days: the usual floor for a "long enough" HSTS lifetime.
local HSTS_MIN_AGE = 15552000

-- Printable ASCII only, bounded: header text is hostile input and a finding
-- detail is JSON.
local function clean(s, max)
  if s == nil then return nil end
  s = s:gsub("[^ -~]", "?")
  return s:sub(1, max or MAX_VALUE)
end

local function lower_trim(s)
  return (s:lower():gsub("^%s+", ""):gsub("%s+$", ""))
end

-- The response when it is a document worth judging, else nil. The second
-- result is true when the body is empty only because the engine cut it (an
-- interrupted answer): the header checks do not judge it, and a check that
-- reads the body says it as coverage (`body-cut-by-engine`).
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
  if body ~= nil and #body == 0 then return nil, resp.body_complete == false end
  return resp
end

local function report(flow, resp, header, problem, extra)
  local detail = {
    header = header,
    problem = problem,
    host = clean(flow.request.host, 255),
    example_path = clean(flow.request.path, 200),
    status = resp.status,
  }
  if extra then
    for k, v in pairs(extra) do detail[k] = v end
  end
  return {
    scope = "host",
    point = "response-header:" .. header:lower(),
    detail = detail,
  }
end

-- Content-Security-Policy -------------------------------------------------

-- Enforcing policies (one string each), from every Content-Security-Policy
-- header; a header may hold several policies separated by commas.
-- The second result is true when more than 16 policies were sent: the rest
-- were not read, and a sound one may be among them.
local MAX_POLICIES = 16

local function csp_policies(resp)
  local out, overflow = {}, false
  for _, value in ipairs(resp.headers:get_all("content-security-policy")) do
    for policy in value:gmatch("[^,]+") do
      if policy:find("%S") then
        if #out < MAX_POLICIES then
          out[#out + 1] = policy
        else
          overflow = true
        end
      end
    end
  end
  return out, overflow
end

local function directives(policy)
  local d = {}
  for part in policy:gmatch("[^;]+") do
    local name, rest = part:match("^%s*([%w%-]+)%s*(.-)%s*$")
    if name then
      name = name:lower()
      if d[name] == nil then d[name] = rest end
    end
  end
  return d
end

-- Why a policy does not restrict scripts, as a list of short reasons.
local function weak_reasons(policy)
  local d = directives(policy)
  local sources = d["script-src"] or d["default-src"]
  if sources == nil then return {} end
  local reasons, nonce = {}, false
  local tokens = {}
  for w in sources:gmatch("%S+") do
    w = w:lower()
    tokens[#tokens + 1] = w
    if w:find("^'nonce%-") or w:find("^'sha256%-") or w:find("^'sha384%-")
      or w:find("^'sha512%-") or w == "'strict-dynamic'" then
      nonce = true
    end
  end
  for _, w in ipairs(tokens) do
    if w == "*" then
      reasons[#reasons + 1] = "any source (*)"
    elseif w == "'unsafe-inline'" and not nonce then
      reasons[#reasons + 1] = "'unsafe-inline'"
    elseif w == "'unsafe-eval'" then
      reasons[#reasons + 1] = "'unsafe-eval'"
    elseif w == "data:" or w == "http:" then
      reasons[#reasons + 1] = w .. " sources"
    end
  end
  return reasons
end

t.check.passive{
  id = "headers.csp-missing",
  title = "Content-Security-Policy header is missing",
  severity = "low",
  confidence = "firm",
  description = "An HTML response carries no enforcing Content-Security-Policy. A CSP limits where scripts and other content may load from and is the main defence in depth against cross-site scripting.",
  remediation = "Send a Content-Security-Policy header on HTML responses, starting from default-src 'self' and adding only the sources the site needs.",
  run = function(flow)
    local resp = document(flow)
    if not resp then return nil end
    if #csp_policies(resp) > 0 then return nil end
    local report_only = resp.headers:has("content-security-policy-report-only")
    return report(flow, resp, "Content-Security-Policy", "missing", { report_only = report_only })
  end,
}

t.check.passive{
  id = "headers.csp-weak",
  title = "Content-Security-Policy allows unsafe script sources",
  severity = "low",
  confidence = "firm",
  description = "Every Content-Security-Policy on this response lets scripts load from any source, or run inline or through eval, which removes most of the protection a CSP gives against cross-site scripting.",
  remediation = "Remove * and 'unsafe-inline'/'unsafe-eval' from script-src (or default-src); use nonces or hashes for inline scripts.",
  run = function(flow)
    local resp = document(flow)
    if not resp then return nil end
    local policies, overflow = csp_policies(resp)
    if #policies == 0 then return nil end
    local first
    for _, p in ipairs(policies) do
      local reasons = weak_reasons(p)
      if #reasons == 0 then return nil end -- one sound policy is enough
      first = first or { reasons = reasons, policy = p }
    end
    if overflow then
      -- A sound policy may sit among the unread ones: coverage, no finding.
      local view = complete.view(nil)
      view:note("policy-cap")
      return view:finish(nil)
    end
    return report(flow, resp, "Content-Security-Policy", "weak", {
      reasons = first.reasons,
      value = clean(first.policy),
    })
  end,
}

-- Strict-Transport-Security (https only) -----------------------------------

t.check.passive{
  id = "headers.hsts-missing",
  title = "Strict-Transport-Security header is missing",
  severity = "low",
  confidence = "firm",
  description = "An HTTPS HTML response has no Strict-Transport-Security header, so a browser that is sent to the plain-http site once can be downgraded by a network attacker.",
  remediation = "Send Strict-Transport-Security: max-age=31536000; includeSubDomains on every HTTPS response.",
  run = function(flow)
    if flow.request.scheme ~= "https" then return nil end
    local resp = document(flow)
    if not resp then return nil end
    if resp.headers:has("strict-transport-security") then return nil end
    return report(flow, resp, "Strict-Transport-Security", "missing")
  end,
}

t.check.passive{
  id = "headers.hsts-weak",
  title = "Strict-Transport-Security lifetime is too short",
  severity = "low",
  confidence = "firm",
  description = "The Strict-Transport-Security header has no max-age or one shorter than 180 days, so browsers forget the site is HTTPS-only soon after the last visit.",
  remediation = "Use max-age=31536000 (one year) or more, with includeSubDomains.",
  run = function(flow)
    if flow.request.scheme ~= "https" then return nil end
    local resp = document(flow)
    if not resp then return nil end
    local value = resp.headers:get("strict-transport-security")
    if not value then return nil end
    local age = tonumber(value:lower():match("max%-age%s*=%s*\"?(%d+)"))
    if age ~= nil and age >= HSTS_MIN_AGE then return nil end
    return report(flow, resp, "Strict-Transport-Security", "weak", {
      max_age = age,
      value = clean(value),
    })
  end,
}

-- X-Content-Type-Options ---------------------------------------------------

t.check.passive{
  id = "headers.content-type-options-missing",
  title = "X-Content-Type-Options header is missing",
  severity = "info",
  confidence = "firm",
  description = "An HTML response lacks X-Content-Type-Options: nosniff, so a browser may guess a different type for content it loads from the site.",
  remediation = "Send X-Content-Type-Options: nosniff on every response.",
  run = function(flow)
    local resp = document(flow)
    if not resp then return nil end
    if resp.headers:has("x-content-type-options") then return nil end
    return report(flow, resp, "X-Content-Type-Options", "missing")
  end,
}

t.check.passive{
  id = "headers.content-type-options-invalid",
  title = "X-Content-Type-Options has a value other than nosniff",
  severity = "info",
  confidence = "firm",
  description = "The only value browsers act on is nosniff; any other value leaves content-type sniffing on.",
  remediation = "Send exactly X-Content-Type-Options: nosniff.",
  run = function(flow)
    local resp = document(flow)
    if not resp then return nil end
    local values = resp.headers:get_all("x-content-type-options")
    if #values == 0 then return nil end
    for _, v in ipairs(values) do
      if lower_trim(v:match("^[^,]*")) == "nosniff" then return nil end
    end
    return report(flow, resp, "X-Content-Type-Options", "invalid", { value = clean(values[1]) })
  end,
}

-- Framing protection -------------------------------------------------------

t.check.passive{
  id = "headers.framing-missing",
  title = "No framing protection (X-Frame-Options or CSP frame-ancestors)",
  severity = "low",
  confidence = "firm",
  description = "An HTML response sets neither X-Frame-Options (DENY or SAMEORIGIN) nor a Content-Security-Policy frame-ancestors directive, so another site can frame the page and trick users into clicking it (clickjacking).",
  remediation = "Send Content-Security-Policy: frame-ancestors 'none' (or 'self'), or X-Frame-Options: DENY (or SAMEORIGIN).",
  run = function(flow)
    local resp = document(flow)
    if not resp then return nil end
    for _, v in ipairs(resp.headers:get_all("x-frame-options")) do
      local first = lower_trim(v:match("^[^,]*"))
      if first == "deny" or first == "sameorigin" then return nil end
    end
    local policies, overflow = csp_policies(resp)
    for _, p in ipairs(policies) do
      local fa = directives(p)["frame-ancestors"]
      if fa and fa:find("%S") and not fa:find("^%s*%*%s*$") then return nil end
    end
    if overflow then
      local view = complete.view(nil)
      view:note("policy-cap")
      return view:finish(nil)
    end
    return report(flow, resp, "X-Frame-Options", "missing")
  end,
}

-- Referrer-Policy ----------------------------------------------------------

local function referrer_meta(resp)
  local body = resp.body
  if not body then return false end
  return body:lower():find("name%s*=%s*[\"']?referrer") ~= nil
end

t.check.passive{
  id = "headers.referrer-policy-missing",
  title = "Referrer-Policy header is missing",
  severity = "info",
  confidence = "firm",
  description = "An HTML response sets no Referrer-Policy, so what a browser sends in the Referer header on outgoing links is left to its default.",
  remediation = "Send Referrer-Policy: strict-origin-when-cross-origin (or no-referrer).",
  run = function(flow)
    local resp, cut = document(flow)
    if not resp then
      if cut and not flow.response.headers:has("referrer-policy") then
        return complete.view(flow.response):finish(nil)
      end
      return nil
    end
    if resp.headers:has("referrer-policy") or referrer_meta(resp) then return nil end
    -- A <meta name=referrer> may sit in the part of the body the engine cut,
    -- or in a body it did not hand over at all (`body-unread`).
    local view = complete.view(resp)
    if not view:complete() then return view:finish(nil) end
    return report(flow, resp, "Referrer-Policy", "missing")
  end,
}

t.check.passive{
  id = "headers.referrer-policy-weak",
  title = "Referrer-Policy sends full URLs to other sites",
  severity = "low",
  confidence = "firm",
  description = "unsafe-url and no-referrer-when-downgrade send the full URL, with its path and query, to other origins; tokens and ids in URLs leak that way.",
  remediation = "Use strict-origin-when-cross-origin, same-origin or no-referrer.",
  run = function(flow)
    local resp = document(flow)
    if not resp then return nil end
    local values = resp.headers:get_all("referrer-policy")
    if #values == 0 then return nil end
    -- Browsers use the last token they recognise.
    local effective
    for _, v in ipairs(values) do
      for token in v:gmatch("[^,]+") do
        token = lower_trim(token)
        if token:find("^[%a%-]+$") then effective = token end
      end
    end
    if effective ~= "unsafe-url" and effective ~= "no-referrer-when-downgrade" then return nil end
    return report(flow, resp, "Referrer-Policy", "weak", { effective = effective })
  end,
}

-- Permissions-Policy -------------------------------------------------------

t.check.passive{
  id = "headers.permissions-policy-missing",
  title = "Permissions-Policy header is missing",
  severity = "info",
  confidence = "firm",
  description = "An HTML response sets no Permissions-Policy (or the older Feature-Policy), so the page and any frame inside it may use powerful browser features the site never needs.",
  remediation = "Send a Permissions-Policy that turns off the features the site does not use, for example camera=(), microphone=(), geolocation=().",
  run = function(flow)
    local resp = document(flow)
    if not resp then return nil end
    if resp.headers:has("permissions-policy") or resp.headers:has("feature-policy") then return nil end
    return report(flow, resp, "Permissions-Policy", "missing")
  end,
}
