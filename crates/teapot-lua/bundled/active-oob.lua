-- Active checks: blind SSRF, XXE, command and template injection with an
-- out-of-band callback (bn-283t, plan 9.12, docs/oob.md).
--
-- A blind flaw shows nothing in the answer: the only sign is that the
-- target calls out. Each check asks for its run's label with `ctx:oob()`
-- (one label per point, check and scan), writes it into fixed payloads, and
-- sends them through `ctx:send` like every other check (scope, the pass, the
-- scan's budget and session). It never reports by itself: the scan matches
-- the interactions the server recorded to the label when it ends (after
-- `scan start --oob-wait`), and a later `teapot oob poll` matches the ones
-- that came late. A match becomes a finding only when the interaction
-- arrived after the first send that carried the label and within the
-- scan's `--oob-window`, from an address that is not teapot's own (the
-- address the server saw the mint come from), and the point's control
-- label was still uncalled when the window closed (until then the point
-- is pending). The engine writes that control into every payload, in the
-- same part of the request where no application acts on it, and sends it
-- once before them with the captured request. Something on the path that
-- fetches the URLs it sees calls it, and the point is then not decided
-- (`path-fetch`). The checks here do nothing for it (bn-76hd).
--
-- `ctx:oob()` refuses as data when the project names no `[oob]` server or
-- the server cannot be used; the run then sends nothing and ends. A scan
-- does not even plan these checks without `[oob]`.
--
-- EVERY PAYLOAD IS FIXED AND HARMLESS. Its only effect on a vulnerable
-- target is to make it contact the label: one HTTP request or one DNS
-- lookup. No payload reads, writes or deletes anything, starts any other
-- program, or asks for output.
--
--   ssrf.oob   the callback URLs as the whole value: `cb.http`, then the
--              label host name forms the server has (`cb.host`, `cb.https`)
--              and the bare DNS name (`cb.dns`, for a field that takes a
--              host name). At most 4.
--   xxe.oob    at an XML point only, the whole document replaced
--              (`document = true`): one general external entity whose system
--              id is `cb.http`, used in the element; then one external
--              parameter entity with the same system id, referenced in the
--              DTD (a parser that resolves DTDs but not general entities
--              still fetches it). No file entity, no recursion. 2.
--   cmdi.oob   a benign value followed by the shell separators `;`, `|`,
--              `&&`, a backtick pair and `$( )`, each running ONE lookup of
--              the label: `nslookup <cb.dns>` when the server answers DNS,
--              and `curl -s <cb.http>` (an HTTP fetch whose output is
--              discarded by the target, never read). No other command. 2.
--   ssti.oob   only template constructs that fetch a URL without running
--              code: Smarty's `{fetch file="<cb.http>"}` and Edge Side
--              Includes' `<esi:include src="<cb.http>"/>` (processed by an
--              edge cache in front of the page). 2.
--
-- Template engines left out of ssti.oob, because none has a construct that
-- fetches a URL or looks up a name without code execution: Jinja2, Twig,
-- FreeMarker, Velocity, Thymeleaf, Pebble, Django, Mako, ERB, Razor, Go
-- templates, Handlebars, Mustache, Liquid and Java EL. Their only way to
-- call out is to run code, and these checks never send code. `ssti.arith`
-- still tests their expression syntaxes in band.
--
-- The checks do not wait for the probe stage's reaction (needs_reaction =
-- false): a blind sink reacts to nothing the probe sends.

local t = require("teapot")

-- The value the command injection payload starts from: never the
-- captured value, which may already hold a command.
local BENIGN = "127.0.0.1"

-- One run's label, or nil when there is none (the run then ends: nothing
-- is sent without a callback).
local function label(ctx)
  local cb = ctx:oob()
  if cb.refused or cb.label == nil then return nil end
  return cb
end

-- Sends `payload` at the point (an edit's options in `opts`); false when
-- the run must end (a refusal or a challenge).
local function send(ctx, payload, opts)
  local r = ctx:send(ctx.point:with(payload, opts))
  return not (r.refused or r.blocked)
end

-- Sends each payload of `list` in order until one cannot be sent.
local function send_all(ctx, list, opts)
  for _, payload in ipairs(list) do
    if not send(ctx, payload, opts) then return end
  end
end

-- ---- ssrf.oob -------------------------------------------------------------------

t.check.active{
  id = "ssrf.oob",
  title = "Server-side request forgery (out-of-band)",
  severity = "high",
  confidence = "firm",
  description = "The target fetched a URL or looked up a host name it was given: the out-of-band server recorded a request for a label that was sent only in this parameter, from an address that is not the scanner's own, after the payload was sent.",
  remediation = "Do not fetch URLs taken from requests. If the feature needs it, allow only fixed hosts and schemes, resolve the name once and refuse private, loopback and link-local addresses, and do not follow redirects to other hosts.",
  profile = "standard",
  points = { "query", "body", "header" },
  payloads = { quick = 4, standard = 4, thorough = 4 },
  baselines = 0,
  oob = true,

  run = function(ctx)
    local cb = label(ctx)
    if cb == nil then return end
    local list = { cb.http }
    if cb.host then list[#list + 1] = cb.host end
    if cb.https then list[#list + 1] = cb.https end
    if cb.dns then list[#list + 1] = cb.dns end
    send_all(ctx, list)
  end,
}

-- ---- xxe.oob --------------------------------------------------------------------

local function xxe_documents(url)
  return {
    '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY tpt_oob SYSTEM "' .. url .. '">]><r>&tpt_oob;</r>',
    '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY % tpt_oob SYSTEM "' .. url .. '"> %tpt_oob;]><r/>',
  }
end

t.check.active{
  id = "xxe.oob",
  title = "XML external entity (out-of-band)",
  severity = "high",
  confidence = "firm",
  description = "An XML parser resolved an external entity: the out-of-band server recorded a fetch of the entity's system id, a URL sent only in this document, from an address that is not the scanner's own, after the document was sent.",
  remediation = "Disable DTD and external-entity processing in every XML parser. If DTDs are required, use a local resolver that refuses network and file resources.",
  profile = "standard",
  points = { "body" },
  payloads = { quick = 2, standard = 2, thorough = 2 },
  baselines = 0,
  oob = true,

  run = function(ctx)
    if ctx.point.location ~= "xml" then return end
    local cb = label(ctx)
    if cb == nil then return end
    send_all(ctx, xxe_documents(cb.http), { document = true })
  end,
}

-- ---- cmdi.oob -------------------------------------------------------------------

-- `command` run after every separator form.
local function separated(command)
  return BENIGN .. ";" .. command .. "|" .. command .. "&&" .. command
    .. "`" .. command .. "`$(" .. command .. ")"
end

t.check.active{
  id = "cmdi.oob",
  title = "OS command injection (out-of-band)",
  severity = "high",
  confidence = "firm",
  description = "The target ran a command it was given: the out-of-band server recorded a lookup or fetch of a label that was sent only after shell separators in this parameter, from an address that is not the scanner's own, after the payload was sent.",
  remediation = "Do not concatenate input into a shell command. Invoke the program directly with an argument vector and validate the argument against an allowlist.",
  profile = "standard",
  points = { "query", "body", "path", "cookie" },
  payloads = { quick = 2, standard = 2, thorough = 2 },
  baselines = 0,
  oob = true,

  run = function(ctx)
    local cb = label(ctx)
    if cb == nil then return end
    local list = {}
    if cb.dns then list[#list + 1] = separated("nslookup " .. cb.dns) end
    list[#list + 1] = separated("curl -s " .. cb.http)
    send_all(ctx, list)
  end,
}

-- ---- ssti.oob -------------------------------------------------------------------

t.check.active{
  id = "ssti.oob",
  title = "Template injection (out-of-band)",
  severity = "high",
  confidence = "firm",
  description = "A template engine evaluated a construct it was given: the out-of-band server recorded a fetch of a URL that was sent only inside a Smarty fetch or an Edge Side Include in this parameter, from an address that is not the scanner's own, after the payload was sent.",
  remediation = "Never build templates from input: pass input to the template as data. Turn off Smarty's {fetch} with a security policy, and do not process ESI in content that holds input.",
  profile = "standard",
  points = { "query", "body", "path", "cookie" },
  payloads = { quick = 2, standard = 2, thorough = 2 },
  baselines = 0,
  oob = true,

  run = function(ctx)
    local cb = label(ctx)
    if cb == nil then return end
    send_all(ctx, {
      '{fetch file="' .. cb.http .. '"}',
      '<esi:include src="' .. cb.http .. '"/>',
    })
  end,
}
