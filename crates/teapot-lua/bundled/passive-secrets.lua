-- Passive checks: secrets in responses (bn-3cr6).
--
-- Read-only: each check looks at a response teapot already captured and
-- never sends. The formats are the ones the redactor knows
-- (crates/teapot-store/src/export/redact.rs): AWS access key ids, GitHub
-- tokens, Slack tokens, Stripe live keys and private key blocks.
--
-- THE VALUE NEVER LEAVES THIS FILE. A finding says where the secret is (the
-- endpoint, the point), what kind it is, how long it is and a masked shape
-- (the format's own four-character prefix, then asterisks), plus a short
-- fingerprint (the start of the SHA-256 of the value) so that two findings
-- about the same key can be told apart and a person holding the key can
-- check it. The value is never put in a title, detail, note or point, and a
-- private key's body is never read into a variable at all.
--
-- When a check does NOT fire:
--   * the format must match whole: a key one character short, in lower case,
--     or glued to more letters (so its word boundary fails) is not a key.
--   * a value the client itself sent (in the URL, a header or the request
--     body) is not a leak: the server only gave it back.
--   * Google API keys (AIza...) are not reported: browsers are meant to hold
--     them, they are restricted by referrer, and a check on them would fire
--     on most sites that embed a map.
--   * Stripe test keys are not reported (they move no money).
--   * a private key needs the base64 body after its header line, not just
--     the words in a sentence.
-- A key that looks like a placeholder (EXAMPLE, FAKE, XXXX, repeated
-- characters) is reported "tentative": it is probably documentation.

local t = require("teapot")
local re = t.util.re
local complete = require("completeness")

local MAX_BODY = 1048576
local MAX_MATCHES = 200
local MAX_REPORTS = 5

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

-- Text a person could read a key in: pages, scripts, data. Not images,
-- archives or other binary.
local function readable(kind)
  return kind == "" or kind:find("^text/") ~= nil or kind:find("json$") ~= nil
    or kind:find("xml$") ~= nil or kind:find("javascript") ~= nil
    or kind:find("ecmascript") ~= nil or kind == "application/x-www-form-urlencoded"
end

-- The readable body (cut to MAX_BODY), and the completeness view of what
-- this read could see (an engine cut or this cut is coverage, never a
-- finding and never a clean pass). A body that exists but is not here, or an
-- empty one the engine cut, gives no body and a view that says so.
local function body_of(flow)
  local resp = flow.response
  if not resp then return nil end
  if flow.request.method == "HEAD" then return nil end
  local status = resp.status
  if not status or status < 200 or status == 204 or status == 304 then return nil end
  if not readable(kind_of(resp)) then return nil end
  local body = resp.body
  if body == nil then
    if complete.unread(resp) then return nil, complete.view(resp) end
    return nil
  end
  local view = complete.view(resp)
  if #body == 0 then
    -- Empty and complete is a clean nothing; empty because the engine cut
    -- it is coverage (`body-cut-by-engine`).
    if view:complete() then return nil end
    return nil, view
  end
  body = view:cut(body, MAX_BODY)
  return body, view
end

-- Whether the request itself held `value` (then the server only echoed it).
-- The second result is true when the request was not searched whole: a
-- body the engine cut (`body_complete` false), a body that exists but is
-- not here (streamed, too large, not read), a body past MAX_BODY, or more
-- than 100 headers. An echo cannot be ruled out then, so the caller reports
-- nothing from that value and notes coverage (bn-g3fx). Only a request with
-- no body, or a complete buffered one, is searched whole.
local function sent_by_client(flow, value)
  local req = flow.request
  if (req.target or ""):find(value, 1, true) then return true end
  local body = req.body
  local unsure = false
  if body then
    if body:sub(1, MAX_BODY):find(value, 1, true) then return true end
    if #body > MAX_BODY or req.body_complete == false then unsure = true end
  elseif req.body_state ~= "none" then
    unsure = true
  end
  local n = 0
  for _, v in req.headers:iter() do
    n = n + 1
    if n > 100 then
      unsure = true
      break
    end
    if v:find(value, 1, true) then return true end
  end
  return false, unsure
end

-- The reports kept: the firm ones (not placeholder-shaped) first, in the order
-- found, at most MAX_REPORTS. Anything dropped is coverage (`report-cap`) and
-- its number is in the first report's `detail.omitted`; a ceiling never hides
-- a real match behind decoys.
local function capped(out, view)
  if #out <= MAX_REPORTS then return out end
  local kept = {}
  for _, r in ipairs(out) do
    if r.confidence == nil and #kept < MAX_REPORTS then kept[#kept + 1] = r end
  end
  for _, r in ipairs(out) do
    if r.confidence ~= nil and #kept < MAX_REPORTS then kept[#kept + 1] = r end
  end
  view:note("report-cap")
  kept[1].detail.omitted = #out - #kept
  return kept
end

local function placeholder(value)
  local upper = value:upper()
  if upper:find("EXAMPLE", 1, true) or upper:find("FAKE", 1, true) or upper:find("XXXX", 1, true)
    or upper:find("DUMMY", 1, true) or upper:find("PLACEHOLDER", 1, true) then
    return true
  end
  -- One character repeated, or a run of the same eight.
  return value:find("(.)%1%1%1%1%1%1%1") ~= nil
end

-- What a finding may say about a value: length, a masked shape, a fingerprint.
local function describe(kind, value)
  return {
    kind = kind,
    length = #value,
    masked = value:sub(1, 4) .. string.rep("*", math.min(#value - 4, 60)),
    fingerprint = t.util.sha256(value):sub(1, 16),
  }
end

-- The check for one format of token.
local function token_check(spec)
  t.check.passive{
    id = "disclosure.secret-" .. spec.kind,
    title = spec.title,
    severity = spec.severity,
    confidence = "firm",
    description = spec.description,
    remediation = spec.remediation,
    run = function(flow)
      local body, view = body_of(flow)
      if not body then return view and view:finish(nil) end
      if not re.find(spec.quick, body) then return view:finish(nil) end
      local out, seen, n = nil, {}, 0
      for m in re.gmatch(spec.pattern, body) do
        n = n + 1
        if n > MAX_MATCHES then
          view:note("match-cap")
          break
        end
        local value = m[0]
        -- A part of a token has another fingerprint than the token. A group of
        -- the pattern matched when the run goes on past the longest token.
        local long = m[1] or m[2]
        if long then view:note("token-size") end
        if not long and not seen[value] and not view:at_cut(m.stop) then
          seen[value] = true
          local sent, unsure = sent_by_client(flow, value)
          if unsure then view:note("request-unread") end
          if not sent and not unsure then
            local detail = describe(spec.kind, value)
            detail.status = flow.response.status
            detail.example_path = clean(flow.request.path, 200)
            out = out or {}
            out[#out + 1] = {
              point = "response-body:" .. detail.fingerprint,
              confidence = placeholder(value) and "tentative" or nil,
              detail = detail,
            }
          end
        end
      end
      if out then return view:attach(capped(out, view)) end
      return view:finish(nil)
    end,
  }
end

token_check{
  kind = "aws-access-key",
  quick = [[(?-u)A[KSGIN][A-Z]{2}[A-Z0-9]{16}]],
  pattern = [[(?-u)\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[A-Z0-9]{16}\b]],
  title = "An AWS access key id is shown in a response",
  severity = "medium",
  description = "A response contains a string in the format of an AWS access key id. On its own the id does not grant access, but it names an account and a user that an attacker can target, and the secret key is often kept beside it.",
  remediation = "Rotate the key in IAM, remove it from the response, and keep credentials out of pages and scripts: use roles or a server-side secrets store.",
}

token_check{
  kind = "github-token",
  quick = [[(?-u)gh[pousr]_|github_pat_]],
  pattern = [[(?-u)\b(?:gh[pousr]_[A-Za-z0-9]{30,255}([A-Za-z0-9])?|github_pat_[A-Za-z0-9_]{20,255}([A-Za-z0-9_])?)]],
  title = "A GitHub token is shown in a response",
  severity = "high",
  description = "A response contains a string in the format of a GitHub personal access, OAuth, user, server or refresh token. Whoever reads the response can act as the token's owner within its scopes.",
  remediation = "Revoke the token on GitHub, remove it from the response, and keep tokens on the server side only.",
}

token_check{
  kind = "slack-token",
  quick = [[(?-u)xox[abprs]-]],
  pattern = [[(?-u)\bxox[abprs]-[A-Za-z0-9-]{10,200}([A-Za-z0-9-])?]],
  title = "A Slack token is shown in a response",
  severity = "high",
  description = "A response contains a string in the format of a Slack API token. Whoever reads the response can act as the token's bot or user within its scopes.",
  remediation = "Revoke the token in Slack, remove it from the response, and keep tokens on the server side only.",
}

token_check{
  kind = "stripe-key",
  quick = [[(?-u)_live_]],
  pattern = [[(?-u)\b(?:sk|rk)_live_[A-Za-z0-9]{16,200}([A-Za-z0-9])?]],
  title = "A Stripe live secret key is shown in a response",
  severity = "critical",
  description = "A response contains a string in the format of a Stripe live secret or restricted key. Whoever reads the response can use it against the account's live data and payments within the key's rights.",
  remediation = "Roll the key in the Stripe dashboard, remove it from the response, and keep secret keys on the server side only (only publishable keys belong in a page).",
}

t.check.passive{
  id = "disclosure.secret-private-key",
  title = "A private key is shown in a response",
  severity = "critical",
  confidence = "firm",
  description = "A response contains a PEM private key block. Whoever reads the response can use the key: to impersonate the server, decrypt its traffic or sign as its owner.",
  remediation = "Replace the key pair, remove the key from the response, and keep private keys off any path the web server publishes.",
  run = function(flow)
    local body, view = body_of(flow)
    if not body then return view and view:finish(nil) end
    if not re.find("(?-u)-----BEGIN ", body) then return view:finish(nil) end
    local out, n = nil, 0
    -- The header line and the first characters of the body only; the key
    -- material itself is never copied out of the response.
    for m in re.gmatch([[(?-u)-----BEGIN ((?:[A-Z]+ )*)PRIVATE KEY-----(?:\s|\\n|\\r)*[A-Za-z0-9+/=]{16}]], body) do
      n = n + 1
      if n > MAX_MATCHES then
        view:note("match-cap")
        break
      end
      out = out or {}
      local label = (m[1] or ""):gsub("%s+$", "")
      out[#out + 1] = {
        point = "response-body:private-key:" .. n,
        detail = {
          kind = "private-key",
          type = clean(label ~= "" and label or "PKCS#8", 20),
          status = flow.response.status,
          example_path = clean(flow.request.path, 200),
        },
      }
    end
    if out then return view:attach(capped(out, view)) end
    return view:finish(nil)
  end,
}
