-- Active SQL-injection checks (bn-3v0p, plan 3.3/9.2/12).
--
-- Three independent checks share only bounded helpers:
--   * error: a balanced-quote control has no database signature, while two
--     different malformed values return the same database-family signature;
--   * boolean: true, false, true, false are each judged against a three-sample
--     baseline, so a rotating token is masked but a repeated row-set change is
--     not;
--   * time: only ctx:timing may confirm, with a control and two delays,
--     after its own screen of the shorter delay on the lane (bn-36jp).
--
-- In quick and standard, error and boolean run only where the scan's probe
-- stage saw the point reflect, error or change the answer (needs_reaction);
-- thorough runs them everywhere.
--
-- Captured values are accepted only from a small positive grammar before a
-- probe is constructed. Existing SQL metacharacters are never replayed.
-- Findings record only point ids, techniques, signature categories, change
-- region names and timing numbers--never payloads or response bytes.

local t = require("teapot")

local SEARCH_MAX = 262144

local function safe_base(value)
  if type(value) ~= "string" or #value == 0 or #value > 128 then return nil end
  if value:find("[^A-Za-z0-9_.%-]") then return nil end
  return value
end

local function usable(r)
  return not r.refused and not r.blocked and r.class == "answered"
    and not r.truncated and type(r.body) == "string"
end

local SIGNATURES = {
  {
    kind = "mysql-syntax",
    needles = { "you have an error in your sql syntax" },
    verify = [[res.body~/(?i)you have an error in your sql syntax/]],
  },
  {
    kind = "postgresql-syntax",
    needles = { "syntax error at or near", "unterminated quoted string" },
    verify = [[res.body~/(?i)(syntax error at or near|unterminated quoted string)/]],
  },
  {
    kind = "sqlite-syntax",
    needles = { "sqlite error", "sqlite3::", "sql logic error" },
    verify = [[res.body~/(?i)(sqlite error|sqlite3::|sql logic error)/]],
  },
  {
    kind = "sql-server-syntax",
    needles = { "unclosed quotation mark", "incorrect syntax near" },
    verify = [[res.body~/(?i)(unclosed quotation mark|incorrect syntax near)/]],
  },
  {
    kind = "oracle-syntax",
    needles = { "ora-01756", "ora-00933", "ora-00936" },
    verify = [[res.body~/(?i)ora-(01756|00933|00936)/]],
  },
}

local function signature_text(text)
  if type(text) ~= "string" then return nil end
  local body = text:sub(1, SEARCH_MAX):lower()
  for i, signature in ipairs(SIGNATURES) do
    for _, needle in ipairs(signature.needles) do
      if body:find(needle, 1, true) then return i end
    end
  end
  return nil
end

local function signature(r)
  if not usable(r) then return nil end
  return signature_text(r.body)
end

-- bn-36jp: the timing screen. A blind delay shows nothing to the probe
-- stage (no reflection, no error, no change), so ctx:timing screens
-- itself (screen = true): on the host's exclusive timing lane it sends the
-- shorter delay once and lets the lane go at once when that answer took
-- less than half the delay (verdict not-suspected); a slower answer goes
-- straight on into the measurement with the lane still held. No delay is
-- ever sent outside the lane, so no two delays overlap at a host. The
-- measurement never accepts less than half the shorter delay (a larger
-- tolerance is inconclusive), so a point it could confirm is never
-- screened out.

local function captured_signature(ctx)
  local response = ctx.flow and ctx.flow.response
  if response == nil then return nil end
  return signature_text(response.body)
end

t.check.active{
  id = "sqli.error",
  title = "SQL injection (database error)",
  severity = "high",
  confidence = "firm",
  description = "Two different malformed values returned the same database-family syntax-error signature while a balanced-quote control did not.",
  remediation = "Use parameterised queries for every value and identifier allowlists where binding is unavailable. Return generic errors to clients and keep database diagnostics in protected logs.",
  profile = "standard",
  points = { "query", "body", "path", "cookie" },
  payloads = { quick = 4, standard = 4, thorough = 4 },
  baselines = 3,
  -- bn-36jp: the probe stage's quote probe is the cheap version of this
  -- check: a value whose unbalanced quote reaches SQL errors there (a new
  -- error text or 5xx) or changes the answer.
  needs_reaction = true,

  run = function(ctx)
    local base_value = safe_base(ctx.point.value)
    if base_value == nil then return end
    -- A database diagnostic already present before probing is not evidence
    -- that either malformed value caused it. Check both the captured answer
    -- and one explicit unmodified control: baseline bodies are deliberately
    -- opaque to checks, and a dynamic page can change after capture.
    if captured_signature(ctx) ~= nil then return end
    local base = ctx:baseline()
    if base.blocked then return end

    local original = ctx:send(ctx.point:with(base_value))
    if original.refused or original.blocked then return end
    if not usable(original) or signature(original) ~= nil then return end

    local control = ctx:send(ctx.point:with(base_value .. "''"))
    if control.refused or control.blocked then return end
    if not usable(control) or signature(control) ~= nil then return end

    local first = ctx:send(ctx.point:with(base_value .. "'"))
    if first.refused or first.blocked then return end
    local found = signature(first)
    if found == nil then return end

    local second = ctx:send(ctx.point:with(base_value .. "')"))
    if second.refused or second.blocked then return end
    if signature(second) ~= found then return end

    local kind = SIGNATURES[found]
    ctx:report{
      confidence = "firm",
      evidence = {
        base,
        { original, role = "control" },
        { control, role = "control" },
        first,
        second,
      },
      detail = {
        point = ctx.point.id,
        technique = "error",
        signature = kind.kind,
        confirmed = true,
        verify = kind.verify,
      },
    }
  end,
}

t.check.active{
  id = "sqli.boolean",
  title = "SQL injection (boolean differential)",
  severity = "high",
  confidence = "firm",
  description = "Two true conditions matched the baseline while two false conditions changed it outside the page's naturally varying regions.",
  remediation = "Use parameterised queries and never concatenate request values into SQL. Keep query structure fixed and bind every data value.",
  profile = "standard",
  points = { "query", "body", "path", "cookie" },
  payloads = { quick = 4, standard = 4, thorough = 4 },
  baselines = 3,
  -- bn-36jp: a false condition changes the rows, and so does the probe
  -- stage's marker in place of the value (no row matches it), or its quote
  -- breaks the query: a point with no reaction there has no differential.
  needs_reaction = true,

  run = function(ctx)
    local base_value = safe_base(ctx.point.value)
    if base_value == nil then return end
    local base = ctx:baseline()
    if base.blocked then return end

    local true_value = base_value .. "' AND '1'='1"
    local false_value = base_value .. "' AND '1'='2"
    local true1 = ctx:send(ctx.point:with(true_value))
    if true1.refused or true1.blocked or not usable(true1) then return end
    local false1 = ctx:send(ctx.point:with(false_value))
    if false1.refused or false1.blocked or not usable(false1) then return end
    local true2 = ctx:send(ctx.point:with(true_value))
    if true2.refused or true2.blocked or not usable(true2) then return end
    local false2 = ctx:send(ctx.point:with(false_value))
    if false2.refused or false2.blocked or not usable(false2) then return end

    local true1_diff = ctx:differs(base, true1)
    local false1_diff, first_verdict = ctx:differs(base, false1)
    local true2_diff = ctx:differs(base, true2)
    local false2_diff, second_verdict = ctx:differs(base, false2)
    if true1_diff or not false1_diff or true2_diff or not false2_diff then return end

    ctx:report{
      confidence = "firm",
      evidence = {
        base,
        { true1, role = "control" },
        false1,
        { true2, role = "control" },
        false2,
      },
      detail = {
        point = ctx.point.id,
        technique = "boolean-differential",
        repeated = true,
        first_changes = first_verdict.changes,
        second_changes = second_verdict.changes,
        -- A response-only verify rule cannot truthfully express "same as
        -- baseline for true, different for false". A status/body proxy would
        -- keep reproducing after parameterisation, so this finding has none.
      },
    }
  end,
}

t.check.active{
  id = "sqli.time",
  title = "SQL injection (time-based)",
  severity = "high",
  confidence = "firm",
  description = "Two different SQL sleep delays tracked their requested durations against controls on the exclusive timing lane.",
  remediation = "Use parameterised queries, least-privilege database accounts, and query timeouts. Do not expose dynamic SQL to request data.",
  profile = "standard",
  points = { "query", "body", "path", "cookie" },
  -- bn-36jp: the screen, sent by ctx:timing on the lane, is one payload.
  payloads = { quick = 1, standard = 1, thorough = 1 },
  baselines = 0,
  timing = true,

  run = function(ctx)
    local base_value = safe_base(ctx.point.value)
    if base_value == nil then return end
    local result = ctx:timing{
      control = ctx.point:with(base_value),
      delays = {
        { ctx.point:with(base_value .. " AND SLEEP(2)"), 2 },
        { ctx.point:with(base_value .. " AND SLEEP(4)"), 4 },
      },
      screen = true,
    }
    if not result.confirmed then return end
    ctx:report{
      confidence = result.confidence,
      evidence = result.evidence,
      detail = {
        point = ctx.point.id,
        technique = "time",
        signature = "sql-sleep-ordering",
        timing = result.detail,
        -- The response-rule grammar has no elapsed-time term; inventing a
        -- body/status verify condition would survive after the delay is fixed.
      },
    }
  end,
}
