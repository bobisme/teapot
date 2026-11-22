-- @NAME@.lua: a teapot lead rule, made by `teapot scripts new lead @NAME@`.
--
-- WHAT A LEAD IS
--   A lead is a hint that a place is worth a closer look: not a finding, and
--   never reported as one. A lead rule is a function that is called for every
--   in-scope flow beside the passive checks, in the check state, with a
--   read-only flow. Like a passive check it never sends (t.http.send raises
--   `not-in-passive`). `teapot leads list` ranks leads by weight; `teapot leads
--   promote` turns one into a finding after a person looked at it.
--
-- WHAT IT RETURNS
--   Nothing, one lead table, or a list of lead tables (at most 16):
--     detail    what you saw (text, at most 2,048 bytes): required
--     point     "<class>:<name>", for example "query:q": the place
--     title     instead of the rule's title
--     follow_up instead of the rule's follow-up command
--   The same rule on the same endpoint and point is one lead, seen again, not
--   a new row each time.
--
-- THE FOLLOW-UP
--   follow_up is a one-line `teapot ...` command. {flow}, {host} and {point}
--   are filled in when the lead is raised, and quoted for a shell, so a name
--   from a hostile page cannot add words to the command. A template that uses
--   {point} refuses a lead that has no point.
--
-- NEXT STEPS
--   teapot scripts check @NAME@   find mistakes without running anything
--   teapot scripts reload        load the script into the running engine
--   A script in a project's .teapot/scripts/ also needs `teapot scripts trust @NAME@`.
--   teapot leads list            the leads, best first

local t = require("teapot")

t.lead{
  -- <family>.<name>, unique across checks and lead rules.
  id = "lead.@CMD@",
  title = "A query value is echoed in the response",
  weight = 5,                 -- 1 to 10: how much a lead is worth a look
  follow_up = "teapot fuzz start {flow} --at {point} --payloads xss",

  run = function(flow)
    local query = flow.request.query
    local response = flow.response
    if not query or not response then
      return
    end
    -- text() is nil when the body is not text or was not kept.
    local body = response:text()
    if not body then
      return
    end
    local leads = {}
    for name, value in query:gmatch("([^&=]+)=([^&]*)") do
      -- Short values match by chance. The value is URL-encoded in the query, so
      -- a value with %XX in it is not found by this simple test: that is fine
      -- for a lead.
      if #value >= 4 and body:find(value, 1, true) then
        leads[#leads + 1] = {
          detail = "the value of the query parameter " .. name .. " appears in the response",
          point = "query:" .. name,
        }
      end
    end
    return leads
  end,
}
