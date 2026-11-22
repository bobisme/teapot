-- Active check: reflected cross-site scripting, with the context detected (bn-1yet).
--
-- WHAT IT DOES
--   The scan's probe stage has already sent a harmless marker to every point
--   and recorded where it came back (`ctx.point.probe.reflects`: HTML text,
--   a double-quoted attribute, a script string, a URL attribute, ...) and
--   which of ' " < > came back raw (`probe.unescaped`). This check does not
--   probe again: it takes the contexts from the probe and sends, for each
--   one, the few breakout payloads that can work there, leaving out any that
--   need a character the probe saw encoded. A point the probe saw silent is
--   not tested (the scan skips it in quick and standard; in thorough this
--   check returns without sending).
--
-- WHAT COUNTS AS A FINDING
--   The payload must land as markup or script in the context where the
--   probe saw the reflection. The answer is parsed with `t.html` (and, for
--   script code, read by a small lexer that knows strings, template literals
--   and comments), and the finding needs a thing the payload made, which a
--   page that merely echoes or encodes the payload cannot show:
--     tag     an element named after the marker (`<tpxssa>`);
--     attr    an attribute named after the marker (`tpxssa=1`);
--     url     a link attribute that starts with `javascript:` and holds the marker;
--     code    the marker call outside every string and comment of a script.
--   An HTML-encoded reflection (`&lt;tpxssa&gt;`), a value inside a JSON
--   string, or a body that is not HTML gives nothing.
--
-- CONFIDENCE
--   firm       the proof above held, and a second payload of the same shape
--              with a different marker proved it again (not one odd answer);
--   tentative  the proof held once and the second could not be sent or did
--              not prove it (budget, a refusal, an unstable page), or the
--              answer named no content type.
--   A challenged or refused send, a truncated body that lacks the proof, and
--   a page that never shows the marker as markup give no finding.
--
-- BUDGET
--   2 sends in quick, 6 in standard, 15 in thorough, per point. Per context
--   at most two payloads and one confirmation are sent; a refusal ends the
--   run (the declared ceiling counts every attempt).
--
-- THE RETEST RULE
--   `detail.verify` is `res.body:"<the punctuation just before the payload,
--   then the payload>"`: true while the page still writes the payload raw at
--   that place. A page that encodes it, or no longer writes it there, is fixed.
--   Only punctuation and spaces of the page go into the rule, never a word or
--   a number of it.
--
-- HARMLESS
--   The payloads name only `tpxss` markers: no call out, no script that does
--   anything (a marker call is a name no page defines), nothing that writes.

local t = require("teapot")

local MAX_CONTEXTS = 4
local MAX_SCRIPTS = 16
local MAX_LEX_STEPS = 400000
local MAX_PREFIX = 24

local LABELS = {
  ["html-text"] = "HTML text",
  ["html-rcdata"] = "title or textarea text",
  ["html-comment"] = "an HTML comment",
  ["html-tag"] = "a tag",
  ["html-attr-double"] = "a double-quoted attribute",
  ["html-attr-single"] = "a single-quoted attribute",
  ["html-attr-unquoted"] = "an unquoted attribute",
  ["html-attr-url"] = "a URL attribute",
  ["script"] = "script code",
  ["script-string-double"] = "a double-quoted script string",
  ["script-string-single"] = "a single-quoted script string",
  ["script-template"] = "a script template literal",
}

local function tag(m) return "<" .. m .. ">" end
local function img(m) return "<img " .. m .. "=1 src=x>" end
local function space_attr(m) return " " .. m .. "=1 x" end

-- Per context: the payloads in order. `needs` are the characters that must
-- have come back raw in the probe; `proof` is what the answer must show.
local PLANS = {
  ["html-text"] = {
    { needs = "<>", proof = "tag", make = tag },
    { needs = "<>", proof = "attr", make = img },
  },
  ["html-rcdata"] = {
    { needs = "<>", proof = "tag", make = function(m) return "</title></textarea><" .. m .. ">" end },
  },
  ["html-comment"] = {
    { needs = "<>", proof = "tag", make = function(m) return "--><" .. m .. ">" end },
  },
  ["html-tag"] = {
    { needs = "", proof = "attr", make = space_attr },
    { needs = "<>", proof = "tag", make = function(m) return "><" .. m .. ">" end },
  },
  ["html-attr-double"] = {
    { needs = '"<>', proof = "tag", make = function(m) return '"><' .. m .. ">" end },
    { needs = '"', proof = "attr", make = function(m) return '" ' .. m .. '=1 x="' end },
  },
  ["html-attr-single"] = {
    { needs = "'<>", proof = "tag", make = function(m) return "'><" .. m .. ">" end },
    { needs = "'", proof = "attr", make = function(m) return "' " .. m .. "=1 x='" end },
  },
  ["html-attr-unquoted"] = {
    { needs = "", proof = "attr", make = space_attr },
    { needs = "<>", proof = "tag", make = function(m) return "><" .. m .. ">" end },
  },
  ["html-attr-url"] = {
    { needs = "", proof = "url", make = function(m) return "javascript:" .. m .. "(1)" end },
  },
  ["script"] = {
    { needs = "", proof = "code", make = function(m) return m .. "(1)" end },
  },
  ["script-string-double"] = {
    { needs = '"', proof = "code", make = function(m) return '";' .. m .. "(1);//" end },
    { needs = "<>", proof = "tag", make = function(m) return "</script><" .. m .. ">" end },
  },
  ["script-string-single"] = {
    { needs = "'", proof = "code", make = function(m) return "';" .. m .. "(1);//" end },
    { needs = "<>", proof = "tag", make = function(m) return "</script><" .. m .. ">" end },
  },
  ["script-template"] = {
    { needs = "", proof = "code", make = function(m) return "${" .. m .. "(1)}" end },
    { needs = "<>", proof = "tag", make = function(m) return "</script><" .. m .. ">" end },
  },
}

-- Is the first character of `needs` ... all of them in the raw set?
local function allowed(needs, raw)
  for i = 1, #needs do
    if not raw[needs:sub(i, i)] then return false end
  end
  return true
end

-- Is some occurrence of `marker` in `text` outside every string, template
-- text and comment? A small lexer; it counts steps and gives up (false) past
-- MAX_LEX_STEPS. A `/` that starts a regular expression is read as a
-- division, so a quote inside one can confuse it: that only ever hides a
-- finding, because the answer must be "code" to count.
local function marker_in_code(text, marker)
  local want, from = {}, 1
  while #want < 8 do
    local s = text:find(marker, from, true)
    if not s then break end
    want[#want + 1] = s
    from = s + 1
  end
  if #want == 0 then return false end
  local nextw, n, i = 1, #text, 1
  local state, quote = "code", nil
  local depth, stack, steps = 0, {}, 0
  while i <= n do
    steps = steps + 1
    if steps > MAX_LEX_STEPS then return false end
    local j
    if state == "code" then
      j = text:find("[\"'`/{}]", i)
    elseif state == "str" then
      j = text:find("[\\\"'\n]", i)
    elseif state == "tmpl" then
      j = text:find("[\\`$]", i)
    elseif state == "line" then
      j = text:find("\n", i, true)
    else
      local _, e = text:find("*/", i, true)
      j = e
    end
    j = j or (n + 1)
    -- every wanted position up to j lies in the state that holds until j
    while want[nextw] and want[nextw] <= j do
      if state == "code" then return true end
      nextw = nextw + 1
    end
    if j > n then return false end
    local c = text:sub(j, j)
    if state == "code" then
      if c == "'" or c == '"' then
        state, quote = "str", c
      elseif c == "`" then
        state = "tmpl"
      elseif c == "/" then
        local d = text:sub(j + 1, j + 1)
        if d == "/" then
          state = "line"
        elseif d == "*" then
          state = "block"
          j = j + 1
        end
      elseif c == "{" then
        depth = depth + 1
      else -- "}"
        if stack[#stack] == depth then
          stack[#stack] = nil
          state = "tmpl"
        end
        depth = depth - 1
      end
    elseif state == "str" then
      if c == "\\" then
        j = j + 1
      elseif c == quote then
        state = "code"
      elseif c == "\n" then
        return false -- an unterminated string: not a script we can read
      end
    elseif state == "tmpl" then
      if c == "\\" then
        j = j + 1
      elseif c == "`" then
        state = "code"
      elseif text:sub(j + 1, j + 1) == "{" then
        depth = depth + 1
        stack[#stack + 1] = depth
        state = "code"
        j = j + 1
      end
    else -- line or block comment ends at j
      state = "code"
    end
    i = j + 1
  end
  return false
end

local URL_ATTRS = { "href", "src", "action", "formaction", "data" }

-- Does the parsed answer show what the payload made?
local function proves(doc, proof, marker)
  if proof == "tag" then
    return #doc:select(marker) > 0
  elseif proof == "attr" then
    return #doc:select("[" .. marker .. "]") > 0
  elseif proof == "url" then
    local parts = {}
    for _, a in ipairs(URL_ATTRS) do parts[#parts + 1] = "[" .. a .. "*='" .. marker .. "' i]" end
    local found = doc:select(table.concat(parts, ","))
    local want = marker:lower()
    for i = 1, math.min(#found, 32) do
      local node = found[i]
      for _, a in ipairs(URL_ATTRS) do
        local v = node:attr(a)
        if v then
          local flat = v:gsub("[%s%c]", ""):lower()
          if flat:sub(1, 11) == "javascript:" and flat:find(want, 1, true) then return true end
        end
      end
    end
    return false
  else -- code
    local scripts = doc:select("script")
    for i = 1, math.min(#scripts, MAX_SCRIPTS) do
      local text = scripts[i].text
      if text and text:find(marker, 1, true) and marker_in_code(text, marker) then return true end
    end
    return false
  end
end

-- The verdict on one answer: true (proof), false, or nil (a thing that must
-- end the run is not decided here). Second result: the answer named no
-- content type.
local function judge(r, plan, marker)
  if r.class ~= "answered" or type(r.body) ~= "string" or #r.body == 0 then return false end
  local ctype = (r:header("content-type") or ""):lower()
  local unnamed = ctype == ""
  if not unnamed and not ctype:find("html", 1, true) then return false end
  if not r.body:find(marker, 1, true) then return false end
  local doc = t.html.parse(r.body)
  return proves(doc, plan.proof, marker), unnamed
end

local function quoted(s)
  return '"' .. s:gsub("\\", "\\\\"):gsub('"', '\\"') .. '"'
end

-- `res.body:"<text before the payload, then the payload>"`, or nil when the
-- answer does not hold the payload as written (nothing honest to retest).
local function verify_rule(body, payload)
  local s = body:find(payload, 1, true)
  if not s then return nil end
  -- Only punctuation and spaces before the payload (`= '`, `: `, `="`): the
  -- page's words and numbers never go into a finding.
  local before = body:sub(math.max(1, s - MAX_PREFIX), s - 1)
  local text = before:match("[^%w%c\128-\255]*$") .. payload
  return "res.body:" .. quoted(text)
end

t.check.active{
  id = "xss.reflected",
  title = "Reflected cross-site scripting",
  severity = "medium",
  description = "A value sent in a request comes back in the page as markup or script, in the place where the page wrote it, so a link that carries the value can run script in a visitor's browser.",
  remediation = "Encode the value for the place where it is written (HTML text, attribute, script string or URL), and allow only http, https and relative links in a link built from input. A Content-Security-Policy without 'unsafe-inline' limits the harm.",
  profile = "quick",
  points = { "query", "body" },
  payloads ={ quick = 2, standard = 6, thorough = 15 },
  baselines = 2,
  needs_reaction = true,

  run = function(ctx)
    local probe = ctx.point.probe
    if type(probe) ~= "table" or probe.blocked then return end
    local raw = {}
    for _, c in ipairs(probe.unescaped or {}) do raw[c] = true end

    for ci, context in ipairs(probe.reflects or {}) do
      if ci > MAX_CONTEXTS then break end
      for _, plan in ipairs(PLANS[context] or {}) do
        if allowed(plan.needs, raw) then
          local payload = plan.make("tpxssa")
          local r = ctx:send(ctx.point:with(payload))
          if r.refused or r.blocked then return end
          local hit, unnamed = judge(r, plan, "tpxssa")
          if hit then
            -- A second payload of the same shape with another marker.
            local confirm = false
            local again = plan.make("tpxssb")
            local r2 = ctx:send(ctx.point:with(again))
            if r2.refused or r2.blocked then
              r2 = nil
            elseif judge(r2, plan, "tpxssb") then
              confirm = true
            end
            local base = ctx:baseline()
            if base.blocked then return end
            local different, verdict = ctx:differs(base, r)
            local evidence = { r }
            if r2 and r2.flow then evidence[#evidence + 1] = r2 end
            evidence[#evidence + 1] = base
            ctx:report{
              title = "Reflected cross-site scripting in " .. (LABELS[context] or context),
              confidence = (confirm and not unnamed) and "firm" or "tentative",
              evidence = evidence,
              detail = {
                context = context,
                point = ctx.point.id,
                name = ctx.point.name,
                location = ctx.point.location,
                payload = payload,
                proof = plan.proof,
                confirmed = confirm,
                differs = different,
                changes = #(verdict.changes or {}),
                csp = r:header("content-security-policy") ~= nil,
                verify = verify_rule(r.body, payload),
              },
            }
            return
          end
        end
      end
    end
  end,
}
