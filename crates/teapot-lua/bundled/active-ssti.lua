-- Active check: server-side template injection (bn-4xv0, plan 3.3).
--
-- Detection is ARITHMETIC ONLY. The check writes one small multiplication in
-- the delimiters of a template syntax (`{{ }}`, `${ }`, `<%= %>`, `#{ }`)
-- into the point and asks one question: did the page print the PRODUCT where
-- it would otherwise have printed the expression text? Nothing else is ever
-- sent: no name lookup, no object access, no call, no file, no command.
--
-- A syntax is reported only when ALL of these hold, in that order:
--   1. the answer is a real answer (not refused, blocked or cut short) and
--      differs from the point's baseline beyond its noise;
--   2. the product of the first expression is in the page as a whole number
--      and was not already in the page without a payload (the captured
--      answer, read from ctx.flow);
--   3. CONTROL: neither the whole literal nor its inner expression text is in
--      the page. A page that merely reflects the input keeps the text, a
--      real engine consumes it;
--   4. CONFIRMATION: a second, different expression in the same syntax gives
--      its own, different product under the same rules.
-- One odd answer is never a finding: a page that already holds the number,
-- an input that is only reflected, a site that changes by itself, all stay
-- silent. A confirmed syntax is "firm"; nothing is reported "tentative".
--
-- Sends: at most one per syntax for the first expression, and one more per
-- syntax that passed it. The profiles declare the ceiling (4 sends in
-- quick, 8 in standard and thorough). A refusal or a challenge ends the run;
-- it is never retried or looped on.
--
-- The finding's detail records `verify`, a response rule (the `flows minimise
-- --keep` grammar) that is true while the finding reproduces: the product is
-- in the answer and the expression text is not. It is true for either of the
-- two requests the check sent, so the retest does not depend on which one
-- the finding's evidence resends.
--
-- Hostile text: the page is read up to the context's cap (and only its first
-- 256 KiB are searched, by linear-time matching), and nothing from the page
-- is copied into a finding: the detail names the syntax and the probe's own
-- constants only.

local t = require("teapot")
local re = t.util.re

-- Two different expressions, each with a product that is unlikely to occur
-- by itself. `text` is the inner expression the page would otherwise echo.
local FIRST = { text = "7*191", product = "1337" }
local SECOND = { text = "13*149", product = "1937" }

-- The syntaxes, in the order they are tried. `name` is how a finding names
-- the syntax; `wrap` writes an expression in it.
local SYNTAXES = {
  { name = "{{ }}", wrap = function(e) return "{{" .. e .. "}}" end },
  { name = "${ }", wrap = function(e) return "${" .. e .. "}" end },
  { name = "<%= %>", wrap = function(e) return "<%= " .. e .. " %>" end },
  { name = "#{ }", wrap = function(e) return "#{" .. e .. "}" end },
}

-- The most of a page that is searched.
local SEARCH_MAX = 262144

-- Whether `product` is in `text` as a whole number (not inside a longer run
-- of digits). Linear time. Bytes: `£` or a hard space beside it is no UTF-8 in
-- a Latin-1 page.
local function has_number(text, product)
  return re.find("(?-u)(?:^|[^0-9])" .. product .. "(?:[^0-9]|$)", text) ~= nil
end

-- Whether a response can be judged: it was answered, whole, with a body.
local function usable(r)
  if r.refused or r.blocked then return false end
  if r.class ~= "answered" then return false end
  if r.truncated then return false end
  return type(r.body) == "string"
end

-- The captured answer's text, or "" when the flow has none stored.
local function captured_text(ctx)
  local response = ctx.flow and ctx.flow.response
  if response == nil then return "" end
  local body = response.body
  if type(body) ~= "string" then return "" end
  return body:sub(1, SEARCH_MAX)
end

-- Whether `r` shows the expression evaluated: the product is in the page
-- (and was not in the captured one) and neither the literal nor the
-- expression text is.
local function evaluated(r, expr, literal, before)
  local body = r.body:sub(1, SEARCH_MAX)
  if body:find(literal, 1, true) or body:find(expr.text, 1, true) then return false end
  -- A number the captured page already had proves nothing.
  if has_number(before, expr.product) then return false end
  return has_number(body, expr.product)
end

local VERIFY = '(res.body:"' .. FIRST.product .. '" and not res.body:"' .. FIRST.text
  .. '") or (res.body:"' .. SECOND.product .. '" and not res.body:"' .. SECOND.text .. '")'

t.check.active{
  id = "ssti.arith",
  title = "Server-side template injection",
  severity = "high",
  confidence = "firm",
  description = "A value is evaluated by a template engine: an arithmetic expression written in the engine's delimiters comes back as its result, not as the text that was sent. The same input can usually run code on the server.",
  remediation = "Never build a template from user input. Pass the value to the template as data and let the engine escape it, or use a logic-less engine.",
  profile = "standard",
  points = { "query", "body", "path", "cookie" },
  payloads = { quick = 4, standard = 8, thorough = 8 },
  baselines = 2,
  -- bn-36jp: a product shows only where the value is printed, and a value
  -- printed by a template engine prints the probe stage's marker too (plain
  -- letters and digits are template text): a point that does not reflect,
  -- error or change has nothing to evaluate in sight.
  needs_reaction = true,

  run = function(ctx)
    local base = ctx:baseline()
    if base.blocked then return end
    local before = captured_text(ctx)

    for _, syntax in ipairs(SYNTAXES) do
      local literal1 = syntax.wrap(FIRST.text)
      local r1 = ctx:send(ctx.point:with(literal1))
      -- A refusal, a challenge or an unusable answer says nothing about the
      -- page, and a refusal is never tried again: the run ends.
      if r1.refused or r1.blocked then return end
      if usable(r1) and evaluated(r1, FIRST, literal1, before) then
        local different, verdict = ctx:differs(base, r1)
        if different then
          local literal2 = syntax.wrap(SECOND.text)
          local r2 = ctx:send(ctx.point:with(literal2))
          if r2.refused or r2.blocked then return end
          if usable(r2) and evaluated(r2, SECOND, literal2, before) then
            ctx:report{
              confidence = "firm",
              evidence = { base, r1, r2 },
              detail = {
                point = ctx.point.id,
                syntax = syntax.name,
                expressions = { FIRST.text, SECOND.text },
                products = { FIRST.product, SECOND.product },
                changes = verdict.changes,
                verify = VERIFY,
              },
            }
            return
          end
        end
      end
    end
  end,
}
