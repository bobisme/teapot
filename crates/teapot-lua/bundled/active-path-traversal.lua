-- Active check: path traversal and local file inclusion (bn-3s39, plan 3.3).
--
-- The check asks only for two conventional, read-only operating-system files
-- through plain, URL-encoded, double-encoded and absolute path forms, and
-- three filter-evasion forms (see PAYLOADS). It does
-- not use a remote URL and it never writes. A status change is not evidence:
-- a response must have the shape of /etc/passwd's root row or win.ini's
-- [fonts]/[extensions] sections.
--
-- One shape is not enough. A reserved missing-file name is sent first as a
-- control and must not have either signature; a matching traversal response
-- is then repeated and must have the same signature again. The baseline, the
-- first response, the confirmation and the control are the evidence. Nothing
-- from a returned file is copied into the finding.

local t = require("teapot")
local re = t.util.re

local CONTROL = "tpt-file-control-4d7a.txt"
local SEARCH_MAX = 16384

local KINDS = {
  {
    name = "etc-passwd",
    match = function(body)
      -- The full name may be in any charset: a character, or a byte that is none.
      return re.find([[(?m)^root:[^:\r\n]{0,128}:0:0:(?:[^\r\n]|(?-u:[^\r\n])){0,512}$]], body) ~= nil
    end,
    verify = [[res.body~/(?m)^root:[^:\r\n]{0,128}:0:0:/]],
  },
  {
    name = "win-ini",
    match = function(body)
      return re.find([[(?im)^\[fonts\]\s*$]], body) ~= nil
        and re.find([[(?im)^\[extensions\]\s*$]], body) ~= nil
    end,
    verify = [[res.body~/\[fonts\]/ res.body~/\[extensions\]/]],
  },
}

-- Ordered so quick deployments find the common Unix form first. Every target
-- has the four required forms; the labels, not the payloads, enter findings.
--
-- Depth (bn-35jk): the plain and encoded forms climb EIGHT levels. A path
-- that is already at the root stays there (`..` above `/` is `/`), so eight
-- levels read the same file from any starting depth up to eight and cost no
-- extra request; two levels missed an application whose document root is
-- five levels down (DVWA's `page`). Three more Unix forms follow the four
-- required ones, for the filters that strip a pattern once (`....//`), that
-- read `;` as the end of a path segment (`..;/`) and that add a file
-- extension after the value (a trailing `%00` ends the name first). They
-- raise the worst case from 10 requests per point to 13 (control, eleven
-- probes, one confirmation).
local UP = string.rep("../", 8)
local UP_NESTED = string.rep("....//", 8)
local UP_SEMI = string.rep("..;/", 8)
local UP_WIN = string.rep("..\\", 8)
local UP_WIN_ENC = string.rep("..%5C", 8)
local UP_WIN_DBL = string.rep("..%255C", 8)

local PAYLOADS = {
  { kind = 1, variant = "plain", value = UP .. "etc/passwd" },
  { kind = 1, variant = "url-encoded", value = string.rep("..%2F", 8) .. "etc%2Fpasswd" },
  { kind = 1, variant = "double-encoded", value = string.rep("..%252F", 8) .. "etc%252Fpasswd" },
  { kind = 1, variant = "absolute", value = "/etc/passwd" },
  { kind = 1, variant = "nested-dots", value = UP_NESTED .. "etc/passwd" },
  { kind = 1, variant = "semicolon", value = UP_SEMI .. "etc/passwd" },
  { kind = 1, variant = "null-byte", value = UP .. "etc/passwd%00" },
  { kind = 2, variant = "plain", value = UP_WIN .. "windows\\win.ini" },
  { kind = 2, variant = "url-encoded", value = UP_WIN_ENC .. "windows%5Cwin.ini" },
  { kind = 2, variant = "double-encoded", value = UP_WIN_DBL .. "windows%255Cwin.ini" },
  { kind = 2, variant = "absolute", value = "C:\\Windows\\win.ini" },
}

local function usable(r)
  return not r.refused and not r.blocked and r.class == "answered"
    and not r.truncated and type(r.body) == "string"
end

local function body(r)
  if not usable(r) then return "" end
  return r.body:sub(1, SEARCH_MAX)
end

local function signature(r)
  local text = body(r)
  for i, kind in ipairs(KINDS) do
    if kind.match(text) then return i end
  end
  return nil
end

t.check.active{
  id = "traversal.file",
  title = "Path traversal or local file inclusion",
  severity = "high",
  confidence = "firm",
  description = "A file path accepted traversal or an absolute path and returned the characteristic structure of a local operating-system file. The same read-only request returned the signature twice, while a missing-file control did not.",
  remediation = "Resolve paths beneath a fixed document root, reject absolute paths and parent segments after every decoding step, and select files by server-side identifiers rather than client-supplied paths.",
  profile = "standard",
  points = { "query", "body", "path", "cookie" },
  -- Worst case: one control, all eleven probes, then one confirmation.
  payloads = { quick = 13, standard = 13, thorough = 13 },
  baselines = 2,
  -- bn-36jp: a value that names a file shows that file, so the probe
  -- stage's marker in its place (a file that does not exist) changes the
  -- answer, errors or comes back in a "not found" message. A point that
  -- does none of that is not read as a file name. When the original value
  -- was itself a missing file (the same "not found" answer for every
  -- name), the endpoint's recorded answer is an error and the planner does
  -- not gate there. The one shape it misses, a missing file that falls back
  -- to the very page the original value gave, is left to the thorough
  -- profile.
  needs_reaction = true,

  run = function(ctx)
    local base = ctx:baseline()
    if base.blocked then return end

    -- A generic page that already has a file-looking row is not evidence.
    local control = ctx:send(ctx.point:with(CONTROL))
    if control.refused or control.blocked then return end
    if not usable(control) or signature(control) ~= nil then return end

    for _, probe in ipairs(PAYLOADS) do
      local first = ctx:send(ctx.point:with(probe.value))
      if first.refused or first.blocked then return end
      local found = signature(first)
      if found == probe.kind then
        -- Confirmation is a second independent observation. A one-off body,
        -- or a different file shape, is silent.
        local second = ctx:send(ctx.point:with(probe.value))
        if second.refused or second.blocked then return end
        if signature(second) ~= found then return end
        local kind = KINDS[found]
        ctx:report{
          confidence = "firm",
          evidence = { base, first, second, { control, role = "control" } },
          detail = {
            point = ctx.point.id,
            technique = "path traversal / local file inclusion",
            kind = kind.name,
            variant = probe.variant,
            confirmed = true,
            verify = kind.verify,
          },
        }
        return
      end
    end
  end,
}
