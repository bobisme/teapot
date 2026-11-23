-- Active check: time-based OS command injection (bn-1stm, plan 3.3/9.2).
--
-- This check uses only ctx:timing. Each delayed value contains every required
-- shell separator form, but every command is `sleep`: no write, delete,
-- interpreter, network client or other command exists in the payload set.
-- The zero-second sleeps exercise the remaining separator forms without
-- changing the delay asked of the exclusive timing lane.

local t = require("teapot")
local BENIGN = "127.0.0.1"

local function delayed(seconds)
  return BENIGN .. ";sleep " .. seconds
    .. "|sleep 0&&sleep 0`sleep 0`$(sleep 0)"
end

t.check.active{
  id = "cmdi.time",
  title = "OS command injection (time-based)",
  severity = "high",
  confidence = "firm",
  description = "Two different sleep delays track the requested duration against controls on the exclusive timing lane, using shell separator forms only.",
  remediation = "Do not concatenate input into a shell command. Invoke the program directly with an argument vector and validate the argument against an allowlist.",
  profile = "standard",
  points = { "query", "body", "path", "cookie" },
  payloads = { quick = 0, standard = 0, thorough = 0 },
  baselines = 0,
  timing = true,

  run = function(ctx)
    -- Never replay the captured value: it may already contain a shell command.
    -- The complete control and delayed values are fixed sleep-only strings.
    local result = ctx:timing{
      control = ctx.point:with(BENIGN),
      delays = {
        { ctx.point:with(delayed(2)), 2 },
        { ctx.point:with(delayed(4)), 4 },
      },
    }
    if not result.confirmed then return end
    ctx:report{
      confidence = result.confidence,
      evidence = result.evidence,
      -- Do not invent a response-body/status verify rule for a timing-only
      -- signal. The current response-rule language cannot judge elapsed time;
      -- such a rule would keep this finding open after the delay was fixed.
      detail = {
        point = ctx.point.id,
        technique = "time",
        kind = "sleep-only-shell-separators",
        separators = { "semicolon", "pipe", "and", "backtick", "command-substitution" },
        timing = result.detail,
      },
    }
  end,
}
