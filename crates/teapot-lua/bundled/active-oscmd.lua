-- Active check: time-based OS command injection (bn-1stm, plan 3.3/9.2).
--
-- This check confirms only with ctx:timing, screened on the lane
-- (bn-36jp, below). Each delayed value contains every required
-- shell separator form, but every command is `sleep`: no write, delete,
-- interpreter, network client or other command exists in the payload set.
-- The zero-second sleeps exercise the remaining separator forms without
-- changing the delay asked of the exclusive timing lane.

local t = require("teapot")
local BENIGN = "127.0.0.1"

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
  -- bn-36jp: the screen, sent by ctx:timing on the lane, is one payload.
  payloads = { quick = 1, standard = 1, thorough = 1 },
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
      screen = true,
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
