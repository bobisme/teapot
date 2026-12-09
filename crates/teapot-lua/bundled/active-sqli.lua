-- Active SQL-injection checks (bn-3v0p, plan 3.3/9.2/12; bn-a86r widens
-- them to the variants a first-line tester expects: G1-G4 of
-- docs/validation/third-party-2026-12.md).
--
-- Three independent checks share only bounded helpers:
--   * error: a balanced-quote control has no database signature, while two
--     different malformed values return the same database-family signature;
--   * boolean: a ladder of injection shapes (G2), each a true and a false
--     condition judged against a three-sample baseline, so a rotating token
--     is masked but a repeated row-set change is not. The payloads ceiling
--     ends the ladder per profile: quick reaches the first shape, standard
--     the shapes a string or a LIKE context needs, thorough the whole
--     ladder;
--   * time: only ctx:timing may confirm, with a control and two delays,
--     after its own screen of the shorter delay on the lane (bn-36jp).
--     G3 widens the delay shapes (numeric, quoted string, postgres,
--     mssql); each shape screens itself, and the payloads ceiling is one
--     screen per shape per profile, so quick stays at the one shape it
--     had.
--
-- In quick and standard, error and boolean run only where the scan's probe
-- stage saw the point reflect, error or change the answer (needs_reaction);
-- thorough runs them everywhere.
--
-- Captured values are accepted only from a small positive grammar before a
-- probe is constructed (bn-a86r G4: the grammar carries the `@`, `:` and
-- space of an email or a spaced name; bn-10kc adds the `/`, `+` and `%` of
-- a URL or path value). Every probe is written with
-- `ctx.point:with(tail, {append = true})`: the captured value goes exactly
-- as captured and only the tail is the check's, so a `%2F` in a path
-- segment, a `%2B` or `%25` in a query or form stays so, and the probe
-- reaches the captured route with the captured value. Not on a macro scan
-- (`ctx.macro`): every send there is built from a fresh run of the macro,
-- the engine refuses an append edit (`macro-target`), and the check writes
-- the whole value, `base .. tail`, with the grammar of before (no `/`, `+`
-- or `%`), so a URL- or path-valued base is probed only on a scan of
-- captured flows (review cr-wbzw8t). Existing SQL metacharacters are
-- never replayed. Findings record only point ids, techniques,
-- signature categories, variant and shape names, change region names and
-- timing numbers--never payloads or response bytes.

local t = require("teapot")

local SEARCH_MAX = 262144

-- bn-a86r (G4): the grammar of before, `[A-Za-z0-9_.-]`, plus `@`, `:`
-- and a space -- what an email or a name with a space carries. bn-10kc
-- adds `/`, `+` and `%`, what a URL or path carries (https://host/a+b,
-- 100%), on a scan of captured flows. There the base is never written by
-- the check: each probe is an
-- appended write (`with(tail, APPEND)`), which sends the captured value's
-- own bytes (a path segment's `%2F`, a query or form `%2B` or `%25` stay
-- so) and only the tail is escaped for the location. Joining
-- `base .. tail` instead would write the decoded value back: a raw `/`
-- splits the route, a raw `+` is a space to a form decoder (cr-yp1k2w).
-- A quote, a backslash, `;`, `#`, `(`, `)`, `=` or any other SQL
-- metacharacter still stops a base: it could pair with the payload's own
-- syntax.
-- On a macro scan the base is written by the check (`base .. tail`), so
-- the grammar of before applies there: no `/`, `+` or `%`.
local function safe_base(ctx)
  local value = ctx.point.value
  if type(value) ~= "string" or #value == 0 or #value > 128 then return nil end
  local grammar = ctx.macro and "[^A-Za-z0-9_.@:%- ]" or "[^A-Za-z0-9_.@:/+%%%- ]"
  if value:find(grammar) then return nil end
  return value
end

-- bn-10kc: every probe is the captured value, as captured, then a tail; on
-- a macro scan, the whole value the check validated, then the tail.
local APPEND = { append = true }

local function probe(ctx, tail)
  if ctx.macro then return ctx.point:with(ctx.point.value .. tail) end
  return ctx.point:with(tail, APPEND)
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
    -- bn-a86r (G1): the space forms above, plus how the Node sqlite3 and
    -- Sequelize and the Python sqlite3 module report it: `SQLITE_ERROR:
    -- near "%'": syntax error` and `sqlite3.OperationalError:
    -- unrecognized token: "'"`. The Python spelling matches on its
    -- `sqlite3.operationalerror` context, not on the bare `unrecognized
    -- token` phrase: an unrelated template or language parser can emit
    -- that phrase, and matching it alone would turn a non-SQL error into
    -- a firm SQL-injection finding (cr-yp1k2w).
    needles = { "sqlite error", "sqlite3::", "sql logic error",
      "sqlite_error", "sqlite3.operationalerror" },
    verify = [[res.body~/(?i)(sqlite error|sqlite_error|sqlite3::|sqlite3\.operationalerror|sql logic error)/]],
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

-- bn-20f3: a production error page can drop the message and keep only the
-- stack (Juice Shop answers 500 with Sequelize SQLite frames and no
-- `SQLITE_ERROR` text). The frame names the driver, not a syntax error: a
-- bound write that a constraint rejects, SQLITE_BUSY or an I/O error shows
-- it too. So it is never a SQL signature. It only backs a separate,
-- tentative report when the odd-quote values show it and the balanced one
-- does not (driver_error below).
local DRIVER_FRAME = "sequelize/lib/dialects/sqlite/"

local function driver_error(r)
  return usable(r) and r.body:sub(1, SEARCH_MAX):lower():find(DRIVER_FRAME, 1, true) ~= nil
end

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
    local base_value = safe_base(ctx)
    if base_value == nil then return end
    -- A database diagnostic already present before probing is not evidence
    -- that either malformed value caused it. Check both the captured answer
    -- and one explicit unmodified control: baseline bodies are deliberately
    -- opaque to checks, and a dynamic page can change after capture.
    if captured_signature(ctx) ~= nil then return end
    local base = ctx:baseline()
    if base.blocked then return end

    local original = ctx:send(probe(ctx, ""))
    if original.refused or original.blocked then return end
    if not usable(original) or signature(original) ~= nil then return end

    local control = ctx:send(probe(ctx, "''"))
    if control.refused or control.blocked then return end
    if not usable(control) or signature(control) ~= nil then return end

    local first = ctx:send(probe(ctx, "'"))
    if first.refused or first.blocked then return end
    local found = signature(first)
    if found == nil then return end

    local second = ctx:send(probe(ctx, "')"))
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

-- bn-20f3: the weaker lead for a page that shows only the driver. It has
-- its own registration so the stored finding carries its own description
-- and remediation, not sqli.error's claim of a syntax-error signature.
t.check.active{
  id = "sqli.driver-error",
  title = "Possible SQL injection (SQLite driver error, class unknown)",
  severity = "medium",
  confidence = "tentative",
  description = "Two values with an odd number of quotes made the Sequelize SQLite driver fail, while a balanced pair did not. The response shows only the driver's stack frames and no SQL error message, so the failure may be a SQL syntax error, but it may also be a constraint, busy or I/O error and may not be SQL injection.",
  remediation = "Review the error by hand: read the server log for the failing statement and check that every request value is bound as a parameter and never concatenated into SQL. Return generic errors to clients.",
  profile = "standard",
  points = { "query", "body", "path", "cookie" },
  payloads = { quick = 4, standard = 4, thorough = 4 },
  needs_reaction = true,

  run = function(ctx)
    local base_value = safe_base(ctx)
    if base_value == nil then return end
    if captured_signature(ctx) ~= nil then return end
    local capture = ctx.flow and ctx.flow.response
    if capture ~= nil and type(capture.body) == "string"
      and capture.body:sub(1, SEARCH_MAX):lower():find(DRIVER_FRAME, 1, true) then return end

    local original = ctx:send(probe(ctx, ""))
    if original.refused or original.blocked then return end
    if not usable(original) or signature(original) ~= nil or driver_error(original) then return end

    local control = ctx:send(probe(ctx, "''"))
    if control.refused or control.blocked then return end
    if not usable(control) or signature(control) ~= nil or driver_error(control) then return end

    local first = ctx:send(probe(ctx, "'"))
    if first.refused or first.blocked then return end
    -- A message the sqli.error signatures know is that check's finding.
    if signature(first) ~= nil or not driver_error(first) then return end

    local second = ctx:send(probe(ctx, "')"))
    if second.refused or second.blocked then return end
    if signature(second) ~= nil or not driver_error(second) then return end

    ctx:report{
      confidence = "tentative",
      evidence = {
        { original, role = "control" },
        { control, role = "control" },
        first,
        second,
      },
      detail = {
        point = ctx.point.id,
        technique = "error",
        signature = "sqlite-driver-error",
        confirmed = false,
        note = "The page shows only the Sequelize SQLite driver's frames: the error class is unknown and may be any driver failure. Review by hand.",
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
  -- bn-a86r (G2): the variant ladder. One failed variant costs two sends
  -- (its round one), a confirmed one four; quick ends after the first
  -- variant, standard after the shapes a plain string or a LIKE context
  -- needs, thorough after the whole ladder.
  payloads = { quick = 4, standard = 8, thorough = 20 },
  baselines = 3,
  -- bn-36jp: a false condition changes the rows, and so does the probe
  -- stage's marker in place of the value (no row matches it), or its quote
  -- breaks the query: a point with no reaction there has no differential.
  needs_reaction = true,

  run = function(ctx)
    local base_value = safe_base(ctx)
    if base_value == nil then return end
    local base = ctx:baseline()
    if base.blocked then return end

    -- bn-a86r (G2): the shapes a tester tries, most common first. A
    -- numeric base is tried in the numeric form first: the pair of quotes
    -- of every other form is a syntax error in a numeric WHERE, hidden or
    -- an error page, so it can never confirm.
    local numeric = base_value:match("^%d+$") ~= nil
    local variants = {}
    local function add(name, tail)
      variants[#variants + 1] = {
        name = name,
        true_tail = tail[1],
        false_tail = tail[2],
      }
    end
    if numeric then
      add("numeric", { " AND 1=1", " AND 1=2" })
    end
    add("string", { "' AND '1'='1", "' AND '1'='2" })
    -- The LIKE form closes the context's own trailing `%'`: in
    -- `LIKE '%q%'` it reads `LIKE '%base%' AND 1=n AND '%'='%'`.
    add("like", { "%' AND 1=1 AND '%'='", "%' AND 1=2 AND '%'='" })
    add("comment", { "' AND 1=1-- -", "' AND 1=2-- -" })
    add("paren", { "')) OR (('1'='1", "')) OR (('1'='2" })

    for _, variant in ipairs(variants) do
      local true1 = ctx:send(probe(ctx, variant.true_tail))
      if true1.refused or true1.blocked or not usable(true1) then return end
      local false1 = ctx:send(probe(ctx, variant.false_tail))
      if false1.refused or false1.blocked or not usable(false1) then return end

      local true1_diff = ctx:differs(base, true1)
      local false1_diff, first_verdict = ctx:differs(base, false1)
      if not true1_diff and false1_diff then
        -- A variant that passes round one repeats once: a one-off page
        -- change never confirms it.
        local true2 = ctx:send(probe(ctx, variant.true_tail))
        if true2.refused or true2.blocked or not usable(true2) then return end
        local false2 = ctx:send(probe(ctx, variant.false_tail))
        if false2.refused or false2.blocked or not usable(false2) then return end

        local true2_diff = ctx:differs(base, true2)
        local false2_diff, second_verdict = ctx:differs(base, false2)
        if not true2_diff and false2_diff then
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
              variant = variant.name,
              repeated = true,
              first_changes = first_verdict.changes,
              second_changes = second_verdict.changes,
              -- A response-only verify rule cannot truthfully express
              -- "same as baseline for true, different for false". A
              -- status/body proxy would keep reproducing after
              -- parameterisation, so this finding has none.
            },
          }
          return
        end
      end
    end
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
  -- bn-a86r (G3): one screen per delay shape; the ceiling is the number
  -- of shapes a profile tries (quick keeps the one shape it had). A
  -- measurement spends the run's timing allowance and the ceiling with
  -- it, so no second shape is screened once one is measured.
  payloads = { quick = 1, standard = 3, thorough = 4 },
  baselines = 0,
  timing = true,

  run = function(ctx)
    local base_value = safe_base(ctx)
    if base_value == nil then return end
    -- bn-a86r (G3): the delay shapes, most common first. Each screens
    -- itself on the lane (screen = true): an answer the shorter delay
    -- lets go at once (not-suspected), the next shape is tried; a slower
    -- one goes on into the measurement. The sqlite randomblob form is
    -- not here: a 300 MB allocation is a denial of service at the target,
    -- not a probe.
    local shapes = {
      { name = "mysql-numeric",
        tail = function(n) return " AND SLEEP(" .. n .. ")" end },
      { name = "mysql-string",
        tail = function(n) return "' AND SLEEP(" .. n .. ")-- -" end },
      { name = "postgres",
        tail = function(n) return "'; SELECT pg_sleep(" .. n .. ")-- -" end },
      { name = "mssql",
        tail = function(n) return "'; WAITFOR DELAY '0:0:" .. n .. "'-- -" end },
    }
    for _, shape in ipairs(shapes) do
      local result = ctx:timing{
        control = probe(ctx, ""),
        delays = {
          { probe(ctx, shape.tail(2)), 2 },
          { probe(ctx, shape.tail(4)), 4 },
        },
        screen = true,
      }
      if result.confirmed then
        ctx:report{
          confidence = result.confidence,
          evidence = result.evidence,
          detail = {
            point = ctx.point.id,
            technique = "time",
            signature = "sql-sleep-ordering",
            shape = shape.name,
            timing = result.detail,
            -- The response-rule grammar has no elapsed-time term;
            -- inventing a body/status verify condition would survive
            -- after the delay is fixed.
          },
        }
        return
      end
      -- Only a fast screen (not-suspected) moves on: a measurement that
      -- did not confirm, or a refusal (the ceiling once one is measured),
      -- ends the run.
      if result.verdict ~= "not-suspected" then return end
    end
  end,
}
