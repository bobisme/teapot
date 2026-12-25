-- What a message's Content-Type says (bn-384g9). Two questions, two answers:
--
--   local media_type = require("media-type")
--   local types = resp.headers:get_all("content-type")   -- or r:header_all(...)
--
--   media_type.of(types)     -- what is this body: the first type named, in
--                            -- lower case, "" when none is
--   media_type.html(types)   -- may a browser render it as HTML
--
-- They differ where a server names several types, in a list or in fields of
-- their own: `text/plain, text/html`. A browser takes the last one it can read
-- (WHATWG Fetch, "extract a MIME type"), others the first. So `html` is true
-- when any of them is HTML: a check that asks it looks at a page too many
-- rather than at one too few. Ask it where the page matters in a browser or
-- where any text is worth reading, and `of` where a body is decoded by type.
--
-- A parameter is no type: `text/plain; note="a, text/html"` is no page. Quoted
-- text goes by as a whole, and a quote that nothing closes takes all the rest.
local re = require("teapot").util.re

local M = {}

-- A field up to the start of any member of its list, the first one first.
local MEMBER = [[(?is-u)^(?:(?:[^"]|"(?:[^"\\]|\\.)*")*?,)??\s*]]
local NAMED = MEMBER .. [[([^;,\s"]+)]]
local HTML = MEMBER .. [[(?:text/html|application/xhtml\+xml)(?:[;,\s]|$)]]

function M.of(types)
  for _, value in ipairs(types) do
    local m = re.match(NAMED, value)
    if m then return m[1]:lower() end
  end
  return ""
end

function M.html(types)
  for _, value in ipairs(types) do
    if re.find(HTML, value) then return true end
  end
  return false
end

return M
