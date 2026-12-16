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
--   * the value of a NAMED field in a response body (`"access_token": "<jwt>"`,
--     `token=<jwt>`): a token in prose, in a <code> sample or in a bare
--     list is not a field of this site and is skipped;
--   * the value of a Set-Cookie of a response;
--   * a `Bearer` token in a request's Authorization header.
-- A token is whatever the token reader accepts or refuses, found by its one
-- recognizer (t.util.jwt.find), wherever it stands: no `eyJ` prefix is
-- assumed, so a header with white space before its `{` or padded segments
-- are tokens too (bn-1u5ys). It is found behind percent, base64 or JSON
-- escapes too, by the one search the token commands use (bn-h6veh): a body
-- token behind an encoding is judged at the field whose value holds it
-- (`"access_token": "<base64 of a jwt>"`).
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
--     windows read per field (in every decoded view), 3 tokens per source,
--     4096 characters per token, and the token search's own decoding bounds
--     (8 steps, 4 MiB); each bound reached is coverage (`candidate-cap`,
--     `<source>-token-cap`, `token-size`, `read-cut`).
--   * a token the token reader refuses (a key twice, so parsers disagree on
--     which value wins; or nesting past 32 levels) is not judged: its word
--     (`jwt-refused-duplicate-key`, `jwt-refused-too-deep`) is coverage of
--     the response, never a clean pass and never a finding (bn-1u5ys).

local t = require("teapot")
local complete = require("completeness")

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

-- The tokens inside `text`, by the one recognizer the Rust side uses
-- (t.util.jwt.find): whatever the token reader accepts or refuses, wherever
-- it stands, no `eyJ` prefix assumed (a header with white space before its
-- `{`, padded segments; bn-1u5ys), as written and behind percent, base64 or
-- JSON escapes (bn-h6veh; an encoded entry's `start` is the first byte the
-- decoders read for it, so field_of names the field whose value holds that
-- copy, each copy on its own: review cr-1ys756). A bound reached is noted,
-- never silent: `candidate-cap`
-- (more windows or tokens than the bounds, or a part past the decoding
-- bounds), `token-size` (a token longer than MAX_TOKEN, unexamined).
local function found_in(text, view, max)
  local list, cut, long = t.util.jwt.find(text, { max = max, tries = MAX_TRIES, token = MAX_TOKEN })
  if cut then view:note("candidate-cap") end
  if long then view:note("token-size") end
  return list
end

-- The name of the field a token is the value of, from the text in front of
-- it: a quoted value (`"access_token": "`, `token='`) or a form field
-- (`access_token=`, the `=` right after the name); nil when it is not the
-- value of a named field (`a sample: <jwt>` is prose).
local function field_of(body, s)
  local before = body:sub(math.max(1, s - 80), s - 1)
  return before:match("([%w_%-%.]+)[\"']?%s*[:=]%s*[\"']$") or before:match("([%w_%-]+)=$")
end

-- Every token the flow shows: a list of { where = point, parsed = table },
-- and the discovery's completeness view. Each source has its own budget, so
-- a body cannot starve a header and the reverse (bn-g3fx): the Authorization
-- header (one token), the Set-Cookie fields (MAX_COOKIE_LINES fields looked
-- at, MAX_TOKENS tokens) and the body (MAX_BODY bytes, MAX_TRIES candidate
-- windows, MAX_TOKENS tokens). A bound reached is NOTED in the view, never
-- silent, and so is a body that exists but is not here (`body-unread`): the
-- caller returns it as coverage beside its findings, once per response. A
-- token the reader refuses is not judged: its word is coverage (bn-1u5ys).
local MAX_COOKIE_LINES = 128

local function tokens(flow)
  local out, seen = {}, {}
  local view = complete.view(flow.response)
  local counts = { cookie = 0, body = 0, auth = 0 }
  local limits = { cookie = MAX_TOKENS, body = MAX_TOKENS, auth = 1 }
  local function add(source, where, entry)
    if entry.refused then
      -- Never a clean pass: the reader's word is coverage (bn-1u5ys).
      view:note(entry.refused)
      return
    end
    local parsed = entry.token
    if seen[entry.text] or type(parsed) ~= "table" then return end
    if type(parsed.header) ~= "table" or type(parsed.payload) ~= "table" then return end
    if counts[source] >= limits[source] then
      view:note(source .. "-token-cap")
      return
    end
    seen[entry.text] = true
    counts[source] = counts[source] + 1
    out[#out + 1] = { where = where, parsed = parsed }
  end

  -- The small sources first.
  local auth = flow.request.headers:get("authorization")
  if auth then
    local run = auth:match("^%s*[Bb][Ee][Aa][Rr][Ee][Rr]%s+(.-)%s*$")
    if run then
      for _, entry in ipairs(found_in(run, view, 2)) do
        add("auth", "request-header:authorization", entry)
      end
    end
  end

  local resp = flow.response
  if resp then
    local lines = resp.headers:get_all("set-cookie")
    if #lines > MAX_COOKIE_LINES then view:note("cookie-line-cap") end
    for i, line in ipairs(lines) do
      if i > MAX_COOKIE_LINES then break end
      local name, value = line:match("^%s*([^=;]+)=([^;]*)")
      if name and value then
        for _, entry in ipairs(found_in(value, view, 2)) do
          add("cookie", "response-cookie:" .. clean(name:lower(), 60), entry)
        end
      end
    end
    local body = resp.body
    if type(body) == "string" and #body > 0 then
      if #body > MAX_BODY then
        -- A cut always notes: unread bytes may hold (or cut) a token.
        view:note("read-cut")
        body = body:sub(1, MAX_BODY)
      end
      for _, entry in ipairs(found_in(body, view, 64)) do
        local name = field_of(body, entry.start)
        if name then add("body", "response-body:" .. clean(name:lower(), 60), entry) end
      end
    end
  end
  return out, view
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
-- The second result is the discovery's completeness view.
-- Findings plus the discovery's coverage record in ONE return value (the
-- host keeps only the first return): a list, or nil when there is neither.
local function with_coverage(out, view)
  if out then return view:attach(out) end
  return view:finish(nil)
end

local function scan_tokens(flow, judge)
  local out
  local list, view = tokens(flow)
  for _, tok in ipairs(list) do
    local r = judge(tok)
    if r then
      out = out or {}
      out[#out + 1] = r
    end
  end
  return out, view
end

local function each_token(flow, judge)
  return with_coverage(scan_tokens(flow, judge))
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
local MAX_CLAIM_DEPTH = 4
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
    -- The claims of every token share one view: a claim bound reached in any
    -- of them is coverage of the response, never a finding of its own.
    local claims = complete.view(nil)
    local out, discovery = scan_tokens(flow, function(tok)
      local found, count, seen = {}, 0, {}
      -- A view of THIS token's claims: it starts complete, whatever the
      -- token's source. Only a claim budget or the depth bound makes it
      -- incomplete; a cut body is the discovery's matter (below).
      local view = complete.view(nil)
      -- Nested claims count too (bn-g3fx, G10): Juice Shop puts the password
      -- hash under `data`. Every ROOT claim is read first (a token is at
      -- most 4,096 characters, so that is cheap and needs no budget); then
      -- the descendants, breadth first, within their own bounds (200 entries
      -- and depth 4). A bound reached without a finding is never an
      -- all-clear and never a finding: it is coverage.
      local function scan(tbl, budget, children)
        local looked = 0
        for name, value in pairs(tbl) do
          if budget and looked >= budget then
            view:note("claim-budget")
            break
          end
          looked = looked + 1
          local kind = type(value)
          if kind == "table" then
            children[#children + 1] = value
          elseif type(name) == "string" and (kind == "string" or kind == "number") and value ~= "" then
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
        return looked
      end
      local level, descendants = { tok.parsed.payload }, 0
      for depth = 1, MAX_CLAIM_DEPTH do
        local children = {}
        for _, tbl in ipairs(level) do
          if depth == 1 then
            scan(tbl, nil, children)
          elseif descendants >= 200 then
            view:note("claim-budget")
            break
          else
            descendants = descendants + scan(tbl, 200 - descendants, children)
          end
        end
        if #children == 0 then break end
        if depth == MAX_CLAIM_DEPTH then
          view:note("claim-depth")
          break
        end
        if #children > 200 then
          view:note("claim-budget")
          break
        end
        level = children
      end
      claims:merge(view)
      if count == 0 then return nil end
      table.sort(found)
      return view:annotate(report(tok, "claims that look like credentials or identifiers", {
        claim_count = count,
        categories = found,
      }))
    end)
    -- Token DISCOVERY and claim bounds: a bound reached (the engine's cut,
    -- a body not read, the body read cap, the candidate cap, a token cap, a claim budget or
    -- depth) means something may sit unseen. That is coverage, recorded once
    -- per response, never a finding.
    discovery:merge(claims)
    local c = discovery:coverage()
    if c then
      out = out or {}
      out[#out + 1] = c
    end
    return out
  end,
}
