-- Completeness of what a passive check could see (bn-g3fx).
--
-- THE RULE: a bound is never a clean pass AND never a finding. A check that
-- cannot see everything says so as COVERAGE, which the engine counts per
-- check and reason (`checks list` health, the scan summary); it never stores
-- coverage as a finding.
--
-- A view is complete only if EVERY bound held:
--   * the engine delivered the body at all: a body that is there but not
--     readable (`body_state` not_read, streamed or too_large), or that has
--     not arrived yet (pending), is the furthest cut of all (`body-unread`);
--   * the engine delivered the whole body (`response.body_complete` is not
--     false: authoritative, never inferred from the length);
--   * the check's own read did not cut the body;
--   * the HTML parser reported no truncation (the forms list, a form's
--     fields) and did not run out of budget;
--   * no local cap of the check was reached (fields, forms, scan and
--     candidate counts, claim levels and depth).
--
-- Use:
--
--   local complete = require("completeness")
--   local view = complete.view(flow.response)   -- notes an engine-cut or unread body
--   if complete.unread(flow.response) then return view:finish(nil) end
--   view:note("read-cut")                       -- any other bound reached
--   ...
--   return view:finish(nil)             -- nothing found: nil, or coverage
--   return view:attach(report)          -- a finding: itself, plus coverage
--
-- A finding is only ever a POSITIVE, observed result. With no positive
-- result and an incomplete view, `finish` returns the coverage record, a
-- table `{ coverage = { reason, ... } }` that a passive check may return
-- alone or inside its list; the engine takes it out of the result before
-- findings are recorded. `attach` returns a positive result untouched,
-- followed by the coverage record when the view is incomplete (a list).
-- A claim or other positive result that is itself only partly proven says
-- `detail.incomplete` through `annotate`.
--
-- Reasons are short fixed words, never data from the wire.

local M = {}

local MAX_REASONS = 8

local View = {}
View.__index = View

-- The body states of a body that exists, or may still come, but whose bytes
-- are not here.
local UNREAD = { not_read = true, streamed = true, too_large = true, pending = true }

-- True when `resp` (a flow.response or nil) has a body the check cannot read.
function M.unread(resp)
  return resp ~= nil and UNREAD[resp.body_state] == true
end

-- A new view of `resp` (a flow.response or nil): only a check that reads the
-- body passes the response (a header-only check passes nil).
function M.view(resp)
  local v = setmetatable({ incomplete = false, reasons = {}, named = {} }, View)
  if M.unread(resp) then v:note("body-unread") end
  if resp ~= nil and resp.body_complete == false then v:note("body-cut-by-engine") end
  return v
end

-- Records that a bound was reached (or a source of truncation seen).
function View:note(reason)
  self.incomplete = true
  if not self.named[reason] and #self.reasons < MAX_REASONS then
    self.named[reason] = true
    self.reasons[#self.reasons + 1] = reason
  end
end

-- Takes over the reasons of another view.
function View:merge(other)
  if other.incomplete then
    self.incomplete = true
    for _, r in ipairs(other.reasons) do self:note(r) end
  end
end

-- True when every bound held so far.
function View:complete()
  return not self.incomplete
end

-- Notes the parser's own truncation of a list (`forms`, `links`).
function View:parsed_list(list, reason)
  if type(list) ~= "table" or list.truncated then self:note(reason or "parser-list") end
end

-- Says on a positive `result` that it was only partly proven.
function View:annotate(result)
  if self.incomplete and type(result) == "table" then
    result.detail = type(result.detail) == "table" and result.detail or {}
    result.detail.incomplete = true
    result.detail.incomplete_reasons = self.reasons
  end
  return result
end

-- The coverage record: nil when the view is complete.
function View:coverage()
  if not self.incomplete then return nil end
  return { coverage = self.reasons }
end

-- The result of a check that may have found nothing: the positive result
-- itself, or (with none) the coverage record of an incomplete view, or nil.
function View:finish(result)
  if result ~= nil then return result end
  return self:coverage()
end

-- A positive result, with the coverage record after it when the view is
-- incomplete (the pair is a list a passive check may return).
function View:attach(result)
  local c = self:coverage()
  if c == nil then return result end
  -- A list of results gets the record appended; one result becomes a pair.
  if type(result) == "table" and result[1] ~= nil then
    result[#result + 1] = c
    return result
  end
  return { result, c }
end

return M
