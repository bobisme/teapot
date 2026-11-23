-- Passive checks: JSON Web Tokens (bn-zuh1).
--
-- Read-only: each check looks at a token teapot already captured and never
-- sends. A token is READ, never verified: t.util.jwt.parse decodes the two
-- base64url segments and measures the signature; nothing here checks a
-- signature against a key, and any party could have written any claim.
--
-- Secrets: a finding names the algorithm, which registered claims the
-- token has or lacks, lifetimes as numbers, and where the token was seen
-- (the point). It NEVER holds the token, its signature, a claim value, or
-- the raw name of a claim: a sensitive claim is reported by category
-- ("password", "ssn", ...), not by its name or value.
--
-- Where a token is looked for (and nowhere else):
--   * the value of a NAMED field in a response body (`"access_token": "eyJ..."`,
--     `token=eyJ...`): a token in prose, in a <code> sample or in a bare
--     list is not a field of this site and is skipped;
--   * the value of a Set-Cookie of a response;
--   * a `Bearer` token in a request's Authorization header.
-- Where a finding is reported (bn-3v5w):
--   * a token ISSUED in a response BODY is judged per PATH that issued it
--     (scope = "path": method and path, no query or form): that is what the
--     reader fixes, so `/login` and `/login?next=...`, or one token endpoint
--     with a password form and a refresh form, are one issuer, while a
--     separate refresh endpoint is its own finding;
--   * a token set by a Set-Cookie is judged once per HOST and cookie name
--     (scope = "host", point = response-cookie:<name>), as the cookies.*
--     checks are: a sliding session cookie re-set on every response is one
--     thing to fix, not one per page;
--   * a token only CARRIED on a request (a Bearer Authorization header) says
--     nothing about the page it is sent to: judged once per HOST, check and
--     place (scope = "host").
--
-- When a check does NOT fire:
--   * a token alone is not a finding: an HS256 token that expires within a
--     year and carries ordinary claims reports nothing;
--   * the "long lifetime" check needs both exp and iat (or nbf), because a
--     lifetime is exp minus the time it was issued; a token with only exp is
--     not guessed at (the "no expiry" check does not apply either);
--   * "no expiry" and "long lifetime" are tentative: the server may bound
--     the token another way (a session record, a revocation list);
--   * bounded: only the first 256 KiB of a body, at most 64 candidate
--     strings looked at, 3 tokens per response, 4096 characters per token.

local t = require("teapot")

local MAX_BODY = 262144
local MAX_TOKEN = 4096
local MAX_TRIES = 64
local MAX_TOKENS = 3
-- A year: past this a lifetime is long for an access token.
local LONG_LIFETIME = 365 * 24 * 3600

-- Printable ASCII only, bounded.
local function clean(s, max)
  if s == nil then return nil end
  s = tostring(s):gsub("[^ -~]", "?")
  return s:sub(1, max or 100)
end

-- Claims the RFC registers; the only names a finding lists by name.
local REGISTERED = { "iss", "sub", "aud", "exp", "nbf", "iat", "jti" }

-- A decoded token, or nil when the string is not one.
local function decode(run)
  if #run > MAX_TOKEN then return nil end
  if not run:find("^eyJ[%w_%-]+%.[%w_%-]+%.[%w_%-]*$") then return nil end
  local ok, parsed = pcall(t.util.jwt.parse, run)
  if not ok or type(parsed) ~= "table" then return nil end
  if type(parsed.header) ~= "table" or type(parsed.payload) ~= "table" then return nil end
  return parsed
end

-- The name of the field a token is the value of, from the text in front of
-- it; nil when it is not the value of a named field.
local function field_of(body, s)
  local before = body:sub(math.max(1, s - 80), s - 1)
  local name = before:match("([%w_%-%.]+)[\"']?%s*[:=]%s*[\"']$")
  return name
end

-- Every token the flow shows: a list of { where = point, parsed = table }.
local function tokens(flow)
  local out, seen = {}, {}
  local function add(where, run)
    if #out >= MAX_TOKENS or seen[run] then return end
    local parsed = decode(run)
    if parsed then
      seen[run] = true
      out[#out + 1] = { where = where, parsed = parsed }
    end
  end

  local resp = flow.response
  if resp then
    for _, line in ipairs(resp.headers:get_all("set-cookie")) do
      local name, value = line:match("^%s*([^=;]+)=([^;]*)")
      if name and value and value:sub(1, 3) == "eyJ" then
        add("response-cookie:" .. clean(name:lower(), 60), value)
      end
    end
    local body = resp.body
    if type(body) == "string" and #body > 0 then
      if #body > MAX_BODY then body = body:sub(1, MAX_BODY) end
      local pos, tries = 1, 0
      while tries < MAX_TRIES and #out < MAX_TOKENS do
        local s = body:find("eyJ", pos, true)
        if not s then break end
        tries = tries + 1
        local run = body:match("^[%w_%-%.]*", s)
        pos = s + math.max(#run, 3)
        local name = field_of(body, s)
        if name then add("response-body:" .. clean(name:lower(), 60), run) end
      end
    end
  end

  local auth = flow.request.headers:get("authorization")
  if auth then
    local run = auth:match("^%s*[Bb][Ee][Aa][Rr][Ee][Rr]%s+(%S+)%s*$")
    if run then add("request-header:authorization", run) end
  end
  return out
end

local function present_claims(payload)
  local have, missing = {}, {}
  for _, c in ipairs(REGISTERED) do
    if payload[c] ~= nil then
      have[#have + 1] = c
    else
      missing[#missing + 1] = c
    end
  end
  return have, missing
end

-- Seconds since the epoch; a millisecond value is brought to seconds.
local function seconds(v)
  if type(v) ~= "number" or v ~= v or v == math.huge or v == -math.huge then return nil end
  if v >= 1e11 and v < 1e14 then v = v / 1000 end
  return math.floor(v)
end

local function report(tok, problem, extra)
  local parsed = tok.parsed
  local have, missing = present_claims(parsed.payload)
  local alg = parsed.header.alg
  local detail = {
    problem = problem,
    algorithm = type(alg) == "string" and clean(alg, 20) or nil,
    registered_claims = have,
    missing_claims = missing,
    signature_bytes = parsed.signature_len,
    seen_in = tok.where,
  }
  if extra then
    for k, v in pairs(extra) do detail[k] = v end
  end
  -- Only a body token belongs to the page that issued it (see the header).
  local in_body = tok.where:sub(1, 14) == "response-body:"
  return { scope = in_body and "path" or "host", point = tok.where, detail = detail }
end

-- Runs `judge(tok)` over the flow's tokens; its non-nil results are reports.
local function each_token(flow, judge)
  local out
  for _, tok in ipairs(tokens(flow)) do
    local r = judge(tok)
    if r then
      out = out or {}
      out[#out + 1] = r
    end
  end
  return out
end

t.check.passive{
  id = "jwt.alg-none",
  title = "A JWT declares no signature algorithm",
  severity = "medium",
  confidence = "firm",
  description = "A token's header says alg is none (or has no alg at all), so the token carries no signature. Anyone can write such a token. Whether the server ACCEPTS an unsigned token cannot be seen passively: this finding is that the token declares it, and that a verifier which honours the header would trust a forgery.",
  remediation = "Issue signed tokens only, and make the verifier fix the allowed algorithms itself instead of reading alg from the token; reject none.",
  run = function(flow)
    return each_token(flow, function(tok)
      local alg = tok.parsed.header.alg
      if alg == nil then return report(tok, "the header has no alg") end
      if type(alg) ~= "string" then return report(tok, "the alg is not text") end
      if alg:lower():match("^%s*(.-)%s*$") == "none" then
        return report(tok, "the header declares alg none")
      end
      return nil
    end)
  end,
}

t.check.passive{
  id = "jwt.long-expiry",
  title = "A JWT lives for more than a year",
  severity = "low",
  confidence = "tentative",
  description = "A token's exp is more than a year after it was issued (iat, or nbf when there is no iat). A stolen long-lived token stays usable for that long. Judged from the claims alone: a server may also bound the token another way, and a refresh or API token may be meant to live long.",
  remediation = "Keep access tokens short (minutes to hours) and use a refresh token that can be revoked.",
  run = function(flow)
    return each_token(flow, function(tok)
      local p = tok.parsed.payload
      local exp = seconds(p.exp)
      local start = seconds(p.iat) or seconds(p.nbf)
      if not exp or not start then return nil end
      local lifetime = exp - start
      if lifetime <= LONG_LIFETIME then return nil end
      return report(tok, "the lifetime is long", {
        lifetime_seconds = lifetime,
        lifetime_days = math.floor(lifetime / 86400),
        threshold_days = math.floor(LONG_LIFETIME / 86400),
      })
    end)
  end,
}

t.check.passive{
  id = "jwt.no-expiry",
  title = "A JWT has no expiry claim",
  severity = "low",
  confidence = "tentative",
  description = "A token has no exp claim, so nothing inside it ends its life. A stolen token then stays usable until the server revokes it by some other means (which a passive check cannot see).",
  remediation = "Put an exp claim in every token, and make the verifier enforce it.",
  run = function(flow)
    return each_token(flow, function(tok)
      local p = tok.parsed.payload
      if p.exp ~= nil then return nil end
      -- An empty claim set is not a session token.
      if next(p) == nil then return nil end
      return report(tok, "the token has no exp claim")
    end)
  end,
}

-- Words that mark a claim as a credential or a personal identifier. A claim
-- is matched on its name and reported by CATEGORY, never by name or value.
local SUBSTRINGS = {
  { "password", "password" },
  { "passwd", "password" },
  { "secret", "secret" },
  { "privatekey", "private key" },
  { "apikey", "api key" },
  { "creditcard", "card number" },
  { "cardnumber", "card number" },
  { "socialsecurity", "ssn" },
}
local WORDS = { ssn = "ssn", pwd = "password", cvv = "card number", cvc = "card number" }

local function category(name)
  local lower = name:lower()
  local squashed = lower:gsub("[^%a%d]", "")
  for _, row in ipairs(SUBSTRINGS) do
    if squashed:find(row[1], 1, true) then return row[2] end
  end
  for word in lower:gmatch("%a+") do
    if WORDS[word] then return WORDS[word] end
  end
  return nil
end

t.check.passive{
  id = "jwt.sensitive-claims",
  title = "A JWT carries a credential or personal identifier in its claims",
  severity = "medium",
  confidence = "firm",
  description = "A token's claims include a name that marks a password, secret, key, card number or national identifier. The claims of a signed token are encoded, not encrypted: anyone who holds the token (a log, a browser history, a proxy) can read them. The finding names the category only, never the claim's name or value.",
  remediation = "Keep credentials and personal identifiers out of tokens; put an opaque reference in the token and look the data up on the server, or encrypt the token (JWE).",
  run = function(flow)
    return each_token(flow, function(tok)
      local found, count, seen = {}, 0, {}
      local looked = 0
      for name, value in pairs(tok.parsed.payload) do
        looked = looked + 1
        if looked > 200 then break end
        local kind = type(value)
        if type(name) == "string" and (kind == "string" or kind == "number") and value ~= "" then
          local c = category(name)
          if c then
            count = count + 1
            if not seen[c] then
              seen[c] = true
              found[#found + 1] = c
            end
          end
        end
      end
      if count == 0 then return nil end
      table.sort(found)
      return report(tok, "claims that look like credentials or identifiers", {
        claim_count = count,
        categories = found,
      })
    end)
  end,
}
