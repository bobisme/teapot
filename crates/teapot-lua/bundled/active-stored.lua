-- Active checks: second-order (stored) XSS and SSTI (bn-3bhm, plan 3.3).
--
-- A stored flaw shows on another page than the one that took the input: a
-- comment saved by a POST and shown on the board, a profile name saved and
-- shown on the profile page. These checks submit one value with a marker,
-- then read back the pages that may show it (`ctx:readback`), and report
-- only when a read-back page shows the value in its live form.
--
-- OPT-IN. A submission is kept by the target: it leaves data there. So the
-- checks declare `stored = true` and run only when the scan was started
-- with `--stored`; they are never in the default set. The submitting
-- request obeys the scan's rules as any other (`--methods all` for a POST,
-- the avoid rule, scope, the pass, the budget).
--
-- MARKERS. Each submission carries `ctx:marker()`: `tps`, ten random
-- letters drawn by the engine for this run, and the call's count. So the
-- marker names one (endpoint, point, check, attempt), and a page that shows
-- it shows that one submission. A read-back page is a GET with NO payload:
-- a marker in it was stored, not reflected.
--
-- What is sent, and what is proof:
--   xss.stored  `'"><tp-MARK></tp-MARK>`: an inert custom element (no script,
--               no event handler, no URL). Proof: the read-back page, parsed
--               as HTML, holds the element `tp-MARK`. An escaped display
--               (`&lt;tp-MARK&gt;`) has the marker as text and no element:
--               no finding.
--   ssti.stored ONE value with the four syntaxes, each after its own marker:
--               `MARKa{{7*191}} MARKb${7*191} MARKc<%= 7*191 %> MARKd#{7*191}`.
--               One value, so a field that keeps only the last value saved
--               still shows every syntax. Proof for a syntax: the page holds
--               its marker followed at once by the product (`MARKa1337`).
--               Only an engine that evaluated the expression can write the
--               product next to a marker no page holds by chance; an escaped
--               or plain display writes the expression text there. A page
--               that also prints the stored source elsewhere (an edit field
--               beside a preview) is still a finding (review cr-1338pw).
-- A marker alone, echoed, is never a finding.
--
-- READ-BACK. The engine chooses the pages (`ctx:readback`): the target of
-- the submission's redirect on the same origin, then the GET pages of the
-- origin that history knows, at most 8 a run and 256 a scan, none whose
-- request target carries the marker (it would show it because it asked).
-- Only a whole `200` page reaches the check. A page left unread (a cap, a
-- refusal, a challenge, any other answer) makes the run unevaluated, never
-- a clean negative; the engine records it, the check need do nothing.
--
-- The whole body the context read is searched (at most its cap,
-- `CheckResponse::MAX_BODY`; a page cut there is unread): no page counts
-- as read with a part left unsearched.
--
-- EVIDENCE. A finding's evidence is { submission, read-back page } and its
-- detail names both: `submitted` ("POST /comments") and `read_back`
-- ("GET /board"). Nothing from a page is copied into a finding: the detail
-- holds the probe's own constants and the two paths.
--
-- No `verify` rule: the submission's own answer need not show the value,
-- so a reproduction of the submission alone could not be judged; the
-- finding keeps its full request (`no-condition`).

local t = require("teapot")
local media_type = require("media-type")

local EXPR = { text = "7*191", product = "1337" }

-- The syntaxes: `wrap` writes an expression in one.
local SYNTAXES = {
  { name = "{{ }}", wrap = function(e) return "{{" .. e .. "}}" end },
  { name = "${ }", wrap = function(e) return "${" .. e .. "}" end },
  { name = "<%= %>", wrap = function(e) return "<%= " .. e .. " %>" end },
  { name = "#{ }", wrap = function(e) return "#{" .. e .. "}" end },
}

-- Whether a response can be judged: answered, whole, with a body.
local function usable(r)
  if r.refused or r.blocked then return false end
  if r.class ~= "answered" then return false end
  if r.truncated then return false end
  return type(r.body) == "string" and #r.body > 0
end

-- "METHOD /path" of the endpoint the check submitted to.
local function submitted(ctx)
  local req = ctx.flow and ctx.flow.request
  if req == nil then return nil end
  local path = (req.path or "/"):match("^[^?#]*")
  return (req.method or "?") .. " " .. path
end

-- Submits `payload` at the point, then reads back. Returns the submission
-- and the read-back result, or nil when the run must end (a refusal, a
-- challenge, nothing read).
local function submit_and_read(ctx, payload)
  local r = ctx:send(ctx.point:with(payload))
  if r.refused or r.blocked then return nil end
  local rb = ctx:readback{ r }
  if rb.refused then return nil end
  return r, rb
end

local function report(ctx, opts)
  local detail = opts.detail
  detail.point = ctx.point.id
  detail.name = ctx.point.name
  detail.location = ctx.point.location
  detail.submitted = submitted(ctx)
  detail.read_back = "GET " .. opts.page.path
  ctx:report{
    confidence = opts.confidence,
    evidence = { opts.submission, opts.page.response },
    detail = detail,
  }
end

-- ---- xss.stored -------------------------------------------------------------

-- Whether `r` shows the element `tag`, and whether it named no content type.
local function shows_element(r, tag, marker)
  if not usable(r) then return false end
  local types = r:header_all("content-type")
  local kind = media_type.of(types)
  local unnamed = kind == ""
  if not (unnamed or kind:find("html", 1, true) or media_type.html(types)) then return false end
  if not r.body:find(marker, 1, true) then return false end
  local doc = t.html.parse(r.body)
  return #doc:select(tag) > 0, unnamed
end

t.check.active{
  id = "xss.stored",
  title = "Stored cross-site scripting",
  severity = "high",
  description = "A value sent in one request is saved and later written into another page as markup, so every visitor of that page runs what one person stored.",
  remediation = "Encode the stored value for the place where each page writes it (HTML text, attribute, script string or URL), on output and on every page that shows it. A Content-Security-Policy without 'unsafe-inline' limits the harm.",
  profile = "quick",
  points = { "query", "body" },
  payloads = { quick = 1, standard = 1, thorough = 1 },
  needs_reaction = false,
  stored = true,

  run = function(ctx)
    local marker = ctx:marker()
    local tag = "tp-" .. marker
    local payload = "'\"><" .. tag .. "></" .. tag .. ">"
    local r, rb = submit_and_read(ctx, payload)
    if r == nil then return end
    for _, page in ipairs(rb.pages) do
      local hit, unnamed = shows_element(page.response, tag, marker)
      if hit then
        report(ctx, {
          confidence = unnamed and "tentative" or "firm",
          submission = r,
          page = page,
          detail = {
            payload = payload,
            marker = marker,
            proof = "element",
          },
        })
        return
      end
    end
  end,
}

-- ---- ssti.stored ------------------------------------------------------------

-- The syntaxes `body` shows evaluated: a marker followed at once by the
-- product.
local function evaluated(body, markers)
  local hits = {}
  for i, syntax in ipairs(SYNTAXES) do
    local m = markers[i]
    if body:find(m .. EXPR.product, 1, true) then
      hits[#hits + 1] = syntax.name
    end
  end
  return hits
end

t.check.active{
  id = "ssti.stored",
  title = "Stored server-side template injection",
  severity = "high",
  confidence = "firm",
  description = "A value sent in one request is saved and later evaluated by a template engine when another page is built: an arithmetic expression stored in the engine's delimiters comes back as its result. The same input can usually run code on the server.",
  remediation = "Never build a template from stored input. Pass the value to the template as data and let the engine escape it, or use a logic-less engine.",
  profile = "quick",
  points = { "query", "body" },
  payloads = { quick = 1, standard = 1, thorough = 1 },
  needs_reaction = false,
  stored = true,

  run = function(ctx)
    local markers, parts = {}, {}
    for i, syntax in ipairs(SYNTAXES) do
      markers[i] = ctx:marker()
      parts[i] = markers[i] .. syntax.wrap(EXPR.text)
    end
    local payload = table.concat(parts, " ")
    local r, rb = submit_and_read(ctx, payload)
    if r == nil then return end
    for _, page in ipairs(rb.pages) do
      local p = page.response
      if usable(p) then
        local hits = evaluated(p.body, markers)
        if #hits > 0 then
          report(ctx, {
            confidence = "firm",
            submission = r,
            page = page,
            detail = {
              syntaxes = hits,
              expression = EXPR.text,
              product = EXPR.product,
              markers = markers,
            },
          })
          return
        end
      end
    end
  end,
}
