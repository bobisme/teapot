-- Passive checks: anti-forgery tokens on state-changing forms (bn-zuh1).
--
-- Read-only: the check looks at an HTML page teapot already captured and
-- never sends. What a passive check can and cannot know: it sees a form and
-- the cookies of one response, not the server. A form with no visible token
-- may be protected by a SameSite cookie, a custom header the page's script
-- adds, or an Origin check, so the finding is TENTATIVE and says what was
-- seen: a POST form (or a GET form that sets a password), no token field, a session cookie that SameSite does not
-- cover.
--
-- When the check does NOT fire:
--   * the page is not a document (2xx GET/POST text/html with a body only);
--   * the form is a GET form (unless it has two or more password fields: a
--     password change by link, bn-g3fx), a `dialog`, a POST login form
--     (exactly one password field), a form with no fields, or a
--     form that posts to another host (that is not this site's forgery);
--   * the form, or the page, carries an anti-forgery token: a field whose
--     name has csrf, xsrf, forgery, authenticity or nonce in it, a hidden
--     field with "token" in its name, or a <meta> or response header of that
--     kind (a script will send it);
--   * there is no sign of a cookie session: the request sent no Cookie and
--     the response set no session-like cookie (with no ambient credential
--     there is nothing for a forged request to ride on);
--   * every session cookie is covered by SameSite: Lax or Strict for a POST
--     form, Strict only for a GET form (Lax rides on a cross-site GET): seen in this
--     response, or remembered for the host in t.store (at most 16 names per
--     host). A cookie the check has not seen set is not guessed about.
--
-- A browser that treats a cookie with no SameSite as Lax (Chrome does) also
-- limits cross-site POSTs, which is one more reason this is a hint and not a
-- verdict.

local t = require("teapot")
local complete = require("completeness")

local MAX_BODY = 524288
local MAX_FORMS = 20
-- Fields of one form that are classified; a form with more (or one the parser
-- cut) is never judged from the part that was read.
local MAX_FIELDS = 200
local MAX_NAMES = 16

local function clean(s, max)
  if s == nil then return nil end
  s = tostring(s):gsub("[^ -~]", "?")
  return s:sub(1, max or 200)
end

local function document(flow)
  local resp = flow.response
  if not resp then return nil end
  local method = flow.request.method
  if method ~= "GET" and method ~= "POST" then return nil end
  local status = resp.status
  if not status or status < 200 or status > 299 then return nil end
  if status == 204 or status == 205 or status == 206 then return nil end
  local ctype = resp.headers:get("content-type")
  if not ctype then return nil end
  local kind = ctype:lower():match("^%s*([^;%s]+)")
  if kind ~= "text/html" and kind ~= "application/xhtml+xml" then return nil end
  local disposition = resp.headers:get("content-disposition")
  if disposition and disposition:lower():find("^%s*attachment") then return nil end
  if resp.body_state == "none" then return nil end
  local body = resp.body
  -- A body that exists but is not here, or an empty one the engine cut: the
  -- page, and no body (`run` says it as `body-unread` or
  -- `body-cut-by-engine` coverage). Only an empty complete body is nothing.
  if type(body) ~= "string" then return complete.unread(resp) and resp or nil end
  if #body == 0 then return resp.body_complete == false and resp or nil end
  return resp, body
end

-- Cookies a site relies on for identity; the same rule as the cookie checks.
local PUBLIC = { "csrf", "xsrf", "consent", "locale", "lang", "theme" }
local WORDS = { "token", "jwt", "login", "remember" }
local SEGMENTS = { sid = true, tok = true, auth = true, sso = true, session = true }

local function session_like(name)
  local lower = name:lower()
  for _, w in ipairs(PUBLIC) do
    if lower:find(w, 1, true) then return false end
  end
  if lower:sub(1, 7) == "__host-" or lower:sub(1, 9) == "__secure-" then return true end
  if lower:find("sess", 1, true) then return true end
  for _, w in ipairs(WORDS) do
    if lower:find(w, 1, true) then return true end
  end
  for seg in lower:gmatch("%a+") do
    if SEGMENTS[seg] then return true end
  end
  return false
end

-- The directory a cookie gets when Set-Cookie names no Path (RFC 6265 5.1.4).
local function default_path(path)
  local p = (path or "/"):match("^[^?#]*")
  if p:sub(1, 1) ~= "/" then return "/" end
  local dir = p:match("^(.*)/[^/]*$")
  if dir == nil or dir == "" then return "/" end
  return dir
end

-- Does the cookie path `c` apply to the request path `p`?
local function path_matches(c, p)
  if c == p then return true end
  if p:sub(1, #c) ~= c then return false end
  return c:sub(-1) == "/" or p:sub(#c + 1, #c + 1) == "/"
end

-- Does `host` fall under the Domain attribute `d`? (Only used to tell a
-- cookie the browser refuses outright; cover never rests on it.)
local function domain_matches(host, d)
  host = host:lower()
  return host == d or (#host > #d and host:sub(-#d - 1) == "." .. d)
end

local MONTHS = {
  jan = 1, feb = 2, mar = 3, apr = 4, may = 5, jun = 6,
  jul = 7, aug = 8, sep = 9, oct = 10, nov = 11, dec = 12,
}
local MONTH_DAYS = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 }

-- Seconds since 1970 for a UTC civil date (days-from-civil).
local function epoch(y, m, d, hh, mm, ss)
  if m <= 2 then y = y - 1 end
  local era = (y >= 0 and y or y - 399) // 400
  local yoe = y - era * 400
  local doy = (153 * (m + (m > 2 and -3 or 9)) + 2) // 5 + d - 1
  local doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
  return (era * 146097 + doe - 719468) * 86400 + hh * 3600 + mm * 60 + ss
end

-- An RFC 6265 5.1.1 cookie date as epoch seconds, or nil when it does not
-- parse completely.
local function parse_cookie_date(text)
  if type(text) ~= "string" or #text > 100 then return nil end
  local flat = text:gsub("[\t\32-\47\59-\64\91-\96\123-\126]", " ")
  local hh, mi, ss, day, month, year
  for tok in flat:gmatch("%S+") do
    local h, m2, s2 = tok:match("^(%d%d?):(%d%d?):(%d%d?)%f[^%d]")
    if not hh and h then
      hh, mi, ss = tonumber(h), tonumber(m2), tonumber(s2)
    elseif not day and tok:match("^%d%d?%f[^%d]") then
      day = tonumber(tok:match("^(%d%d?)"))
    elseif not month and MONTHS[tok:sub(1, 3):lower()] and tok:sub(1, 3):match("%a%a%a") then
      month = MONTHS[tok:sub(1, 3):lower()]
    elseif not year and tok:match("^%d%d%d?%d?%f[^%d]") then
      year = tonumber(tok:match("^(%d%d%d?%d?)"))
    end
  end
  if not (hh and day and month and year) then return nil end
  if year >= 70 and year <= 99 then year = year + 1900 end
  if year >= 0 and year <= 69 then year = year + 2000 end
  if year < 1601 or hh > 23 or mi > 59 or ss > 59 or day < 1 then return nil end
  local limit = MONTH_DAYS[month]
  if month == 2 and (year % 4 == 0 and (year % 100 ~= 0 or year % 400 == 0)) then limit = 29 end
  if day > limit then return nil end
  return epoch(year, month, day, hh, mi, ss)
end

-- An RFC 3339 instant (`2026-11-19T10:00:01.5+02:00`) as epoch seconds with
-- the fraction, or nil when it does not parse completely. The offset is
-- applied: a HAR entry may carry any offset, and two stamps in different
-- offsets must still compare as instants.
local function instant(stamp)
  if type(stamp) ~= "string" or #stamp > 64 then return nil end
  local y, mo, d, h, mi, sec, rest =
    stamp:match("^(%d%d%d%d)%-(%d%d)%-(%d%d)[Tt ](%d%d):(%d%d):(%d%d)(.*)$")
  if not y then return nil end
  y, mo, d, h, mi, sec = tonumber(y), tonumber(mo), tonumber(d), tonumber(h), tonumber(mi), tonumber(sec)
  if mo < 1 or mo > 12 or d < 1 or h > 23 or mi > 59 or sec > 60 then return nil end
  local limit = MONTH_DAYS[mo]
  if mo == 2 and (y % 4 == 0 and (y % 100 ~= 0 or y % 400 == 0)) then limit = 29 end
  if d > limit then return nil end
  local frac = 0
  local digits, after = rest:match("^%.(%d+)(.*)$")
  if digits then
    frac = tonumber("0." .. digits:sub(1, 9))
    rest = after
  end
  local offset
  if rest == "Z" or rest == "z" then
    offset = 0
  else
    local sign, oh, om = rest:match("^([+-])(%d%d):(%d%d)$")
    if not sign then return nil end
    oh, om = tonumber(oh), tonumber(om)
    if oh > 23 or om > 59 then return nil end
    offset = (oh * 3600 + om * 60) * (sign == "-" and -1 or 1)
  end
  return epoch(y, mo, d, h, mi, sec) - offset + frac
end

-- When the response's head was complete, as epoch seconds with the fraction
-- (`instant`), or nil: a browser applies Set-Cookie once it has the whole
-- head, so this is both when a cookie's life starts (Max-Age counts from
-- it) and what orders two responses' cookies (a head that started first can
-- complete last). Flow ids follow the REQUEST start, so two responses in
-- flight at once can complete in the other order; this key is the check on
-- that. A missing or invalid stamp proves nothing: a cookie whose life
-- needs it is not tracked, and the flow is unordered (`samesite_state_of`),
-- as is one equal to the newest (the order of the two is unknowable).
-- (Not from `timing`, which is not final before the flow has ended: the
-- cookies are remembered at the first look, in the order they came.)
local function arrival(flow)
  return instant(flow.response and flow.response.headers_done)
end

-- The time a cookie's life is judged at: the head's completion (`arrival`).
local flow_time = arrival

-- The host that selects the cookie jar: lowercased, without a trailing dot.
-- A browser keeps cookies per host, never per port (and a Secure cookie is
-- still judged per receipt and per form), so the port is no part of it.
local function jar_host(flow)
  return (flow.request.host:lower():gsub("%.$", ""))
end

-- The session-like cookies this response sets, as identities (name, Domain,
-- Path): { name, id, mode, secure, path, gone, eligible }. `mode` is "lax",
-- "strict" or "none". `gone`: being deleted (empty value, Max-Age 0 or less,
-- an Expires in the past). `rejected`: the Domain is not one the host falls
-- under. `eligible`: the cookie may give SameSite cover at all, which
-- needs ALL of (fail closed: when acceptance by a browser cannot be proven,
-- the cookie covers nothing):
--   * host-only (no Domain), or a Domain exactly equal to the host (no other
--     Domain is trusted, so no public-suffix list is needed);
--   * a lifetime that is provable: a session cookie, Max-Age above 0, or an
--     Expires that parses completely and is after the response's own time
--     (a duplicate Max-Age, Expires or Domain is not provable);
--   * its prefix rules hold (__Secure- needs Secure; __Host- needs Secure,
--     Path=/ and no Domain), and a Secure cookie came over https.
-- A Secure cookie is accepted only from an https response, and then covers
-- a form only on https (checked per form).
-- `vh` is a short hash of the value and `exp` the absolute end of life in
-- epoch seconds (nil for a session cookie); `form_cover` needs both.
-- The second result is true when a cap stopped the reading (more session
-- cookies or Set-Cookie fields than are read): the rest are unknown.
-- Values and other attributes are never kept.
local MAX_NAME = 128
local MAX_COOKIES = 32
local MAX_COOKIE_LINES = 128

local function set_cookies(flow, resp)
  local out = {}
  local overflow = false
  local now = flow_time(flow)
  for n, line in ipairs(resp.headers:get_all("set-cookie")) do
    if n > MAX_COOKIE_LINES then
      overflow = true
      break
    end
    local pair, rest = line:match("^([^;]*)(.*)$")
    local name, value = pair:match("^%s*([^=]-)%s*=%s*(.-)%s*$")
    if name and name ~= "" and session_like(name) and #out >= MAX_COOKIES then
      -- More session cookies than are read: the rest are unknown.
      overflow = true
      break
    end
    if name and name ~= "" and session_like(name) then
      local seen = { samesite = 0, domain = 0, path = 0, ["max-age"] = 0, expires = 0 }
      local same, domain, path, age, expires, secure
      for attr in rest:gmatch(";([^;]*)") do
        local k, v = attr:match("^%s*([^=%s]+)%s*=?%s*(.-)%s*$")
        k = k and k:lower()
        if k == "secure" then secure = true end
        if k and seen[k] ~= nil then
          seen[k] = seen[k] + 1
          if k == "samesite" then same = v:lower()
          elseif k == "domain" then domain = v:lower():gsub("^%.", "")
          elseif k == "path" then path = v:sub(1, 1) == "/" and v or nil
          elseif k == "max-age" then age = v:match("^%-?%d+$") and tonumber(v) or false
          elseif k == "expires" then expires = v
          end
        end
      end
      local entry = {
        name = name,
        mode = (same == "lax" or same == "strict") and same or "none",
        secure = secure == true,
        path = path or default_path(flow.request.path),
        domain = domain or "",
        gone = value == "",
        eligible = true,
      }
      -- Which cookie it is, by a hash of its value (the value itself is
      -- never kept). Without a hash a sent cookie cannot be matched to it.
      local hashed, digest = pcall(t.util.sha256, value or "")
      if hashed and type(digest) == "string" then entry.vh = digest:sub(1, 16) end
      local host = jar_host(flow)
      if entry.domain ~= "" and not domain_matches(host, entry.domain) then
        entry.rejected = true
      end
      if entry.domain ~= "" and entry.domain ~= host then entry.eligible = false end
      if seen.domain > 1 or seen["max-age"] > 1 or seen.expires > 1 or seen.samesite > 1 then
        entry.eligible = false
      end
      if age ~= nil then
        -- Max-Age takes precedence over Expires.
        if age == false then
          entry.eligible = false
        elseif age <= 0 then
          entry.gone = true
        elseif now == nil then
          entry.eligible = false
        else
          entry.exp = now + age
        end
      elseif expires ~= nil then
        local at = parse_cookie_date(expires)
        if at == nil or now == nil then
          entry.eligible = false
        elseif at <= now then
          entry.gone = true
        else
          entry.exp = at
        end
      end
      -- A browser ignores a Secure cookie (and any __Secure-/__Host- one,
      -- which must be Secure) received over a non-secure connection
      -- (RFC 6265bis 5.7): acceptance is judged at receipt, whatever
      -- scheme the later form uses. http://localhost is no exception.
      if entry.secure and tostring(flow.request.scheme):lower() ~= "https" then
        entry.eligible = false
      end
      -- Cookie names are case-sensitive: `sid` and `SID` are two cookies, so
      -- the name is kept exactly. Only the classification and the prefix
      -- rules fold case (6265bis reads the prefixes case-insensitively; a
      -- case-sensitive reader would accept more, so folding is the stricter).
      local lname = entry.name:lower()
      if #entry.name > MAX_NAME then
        -- Too long to track in the host's state.
        overflow = true
      end
      if lname:sub(1, 9) == "__secure-" and not entry.secure then entry.eligible = false end
      if lname:sub(1, 7) == "__host-"
        and not (entry.secure and entry.path == "/" and entry.domain == "") then
        entry.eligible = false
      end
      -- The identity a browser stores it under (RFC 6265 5.3 step 11): a
      -- host-only cookie's domain is the host, so `Domain=<the host>` names
      -- the same cookie and a later one of the two replaces the earlier.
      local stored_domain = entry.domain ~= "" and entry.domain or host
      entry.id = ("%d|%s|%s|%s"):format(#entry.name, entry.name, stored_domain, entry.path)
      out[#out + 1] = entry
    end
  end
  return out, overflow
end

-- The session-like pairs the request sent, by exact name (names are case-sensitive):
-- name -> { n = how many pairs carry the name, h = hash of the value of the
-- first }. `order` lists the names. The third result is true when the header
-- holds more pairs than are read: a pair that was not read may be a session
-- cookie, so nothing can be proven and the form has no cover.
local MAX_PAIRS = 64

local function request_cookies(flow)
  local out, order, n = {}, {}, 0
  local overflow = false
  for _, line in ipairs(flow.request.headers:get_all("cookie")) do
    for pair in line:gmatch("[^;]+") do
      n = n + 1
      if n > MAX_PAIRS then
        overflow = true
        break
      end
      local name, value = pair:match("^%s*([^=%s]+)%s*=?%s*(.-)%s*$")
      if name and session_like(name) then
        local seen = out[name]
        if seen then
          seen.n = seen.n + 1
        else
          local ok, digest = pcall(t.util.sha256, value or "")
          out[name] = { n = 1, h = ok and type(digest) == "string" and digest:sub(1, 16) or nil }
          order[#order + 1] = name
        end
      end
    end
    if overflow then break end
  end
  return out, order, overflow
end

local MAX_IDS = 32

-- Hosts whose remembered state cannot be trusted for the rest of this run
-- (a failed write that could not be undone): key -> true.
local DISABLED = {}

-- Writes the host's state. A failed write leaves what the store holds
-- unknown, so the host's entry is deleted and the host is disabled in memory
-- too (a deleted entry would read as "never seen", which is not no cover).
-- The caller gives no cover. True on success.
local function save(key, value)
  if pcall(t.store.set, key, value) then return true end
  pcall(t.store.delete, key)
  DISABLED[key] = true
  return false
end

-- Whether what the host's state says of the cookies in play is what it was
-- when this flow's response came (bn-3k31k). `known.names[name]` holds the
-- flow that last changed anything of that name, as { flow id, arrival }. A
-- later flow that changed other cookies says nothing about this one: a page
-- that took long to end is judged after many later flows. The cookies in play
-- are those the request sent, each last changed by a flow that came before
-- this one by id AND by arrival, and those this response set, each last
-- changed by this very flow (the same id AND the same arrival: it was looked
-- at before, while its body was arriving). Anything else is unknown.
local function same_time(a, b)
  -- An arrival goes through the store as a decimal, so its last bit may move.
  return math.abs(a - b) < 1e-6
end

local function unchanged_since(known, flow, cookies, at)
  if at == nil then return false end
  local sent, _, overflow = request_cookies(flow)
  if overflow then return false end
  local own = {}
  for _, e in ipairs(cookies) do own[e.name] = true end
  for name in pairs(sent) do own[name] = own[name] or false end
  for name, mine in pairs(own) do
    local last = known.names[name]
    if type(last) ~= "table" or type(last[1]) ~= "number" or type(last[2]) ~= "number" then return false end
    local same = same_time(last[2], at)
    if mine and not (last[1] == flow.id and same) then return false end
    if not mine and (last[1] >= flow.id or last[2] >= at or same) then return false end
  end
  return true
end

-- What the host's session cookies are, as far as this check has seen them:
-- `ids` (identity -> entry) and `names` (every session-like name ever set,
-- with the flow that last changed it).
-- Remembered per host in t.store (key v13, a digest of the whole host: an older store held names only,
-- which cannot tell two cookies of one name apart, and is ignored; a name stored as `true`, before
-- names had a stamp, was changed at an unknown time).
-- Updated with the cookies this response sets.
local function samesite_state_of(flow, resp)
  -- The key holds a digest of the WHOLE canonical host, never a truncation of
  -- it: two long hosts with one prefix are two jars.
  local okh, digest = pcall(t.util.sha256, jar_host(flow))
  if not okh or type(digest) ~= "string" or #digest ~= 64 then
    return { disabled = true, ids = {}, names = {}, fresh = {} }
  end
  local key = "csrf-samesite-v13:" .. digest
  -- No cover from a host whose state is unknown, overflowed or unwritable.
  local off = { disabled = true, ids = {}, names = {}, fresh = {} }
  local bound = { disabled = true, bound = true, ids = {}, names = {}, fresh = {} }
  if DISABLED[key] == "bound" then return bound end
  if DISABLED[key] then return off end
  local ok, known = pcall(t.store.get, key)
  if not ok then return off end
  if type(known) == "table" and known.overflowed then
    DISABLED[key] = "bound"
    return bound
  end
  if known == nil then
    known = { ids = {}, names = {}, hw = 0, hwk = 0 }
  elseif type(known) ~= "table" or type(known.ids) ~= "table" or type(known.names) ~= "table"
    or type(known.hw) ~= "number" or type(known.hwk) ~= "number" then
    -- Something else than this check wrote it, or it is damaged: unknown.
    DISABLED[key] = true
    return off
  end
  local count = 0
  for _ in pairs(known.ids) do count = count + 1 end
  local names = 0
  for _ in pairs(known.names) do names = names + 1 end
  local changed = false
  local fresh = {}
  local now = flow_time(flow)
  -- Updates are ORDERED by flow id (ids only grow). `known.hw` is the highest
  -- flow id that changed the host's state; a flow BELOW it may change
  -- nothing (not a set, a new identity, a replace, a delete, an expiry or an
  -- overflow clear): the rejection is counted (`stale`) and said as
  -- coverage. So a removal can never be forgotten into a restorable state:
  -- an older flow cannot bring back what a newer one removed, and no
  -- tombstones are needed. An entry from a store without `hw` is unknown.
  local fid = flow.id
  if type(fid) ~= "number" or fid <= 0 then return off end
  local stale = 0
  local cookies, overflow = set_cookies(flow, resp)
  -- A flow whose place in the order cannot be trusted never uses or changes
  -- the cross-flow cover: below the high-water id (a replay or a filtered
  -- slice), arrived before the high-water flow's response although its id is
  -- higher (concurrent responses that crossed), or no arrival time at all.
  -- Its own page then gives coverage only (never a finding, never a pass).
  -- Two exceptions (bn-3k31k), both for a flow judged again or late because
  -- its body took long: the newest change is this very flow's own, by id AND
  -- by time (never by the time alone), so nothing came after it and it is
  -- applied again to the same end; or nothing that came after it touched a
  -- cookie in play (`unchanged_since`), and then the state is read, not written.
  local at = arrival(flow)
  local reason
  local again = at ~= nil and fid == known.hw and same_time(at, known.hwk)
  if fid < known.hw then
    reason = "stale"
  elseif not again and (at == nil or at <= known.hwk) then
    -- Equal to the newest change: which head completed first is unknowable.
    reason = "unordered"
  end
  if reason and not overflow and unchanged_since(known, flow, cookies, at) then
    local ids = {}
    for id, e in pairs(known.ids) do
      if type(e) == "table" and (e.exp == nil or at < e.exp) then ids[id] = e end
    end
    return { ids = ids, names = known.names, fresh = cookies, overflow = false, stale = 0 }
  end
  if reason then
    -- Judged on its own request and response alone: the stored state is
    -- neither read nor written. Its own Set-Cookie is evidence of this flow,
    -- so a form covered by a cookie this very response sets still passes;
    -- anything else is coverage only (`form_cover`, `untrusted`).
    local own, own_ids, own_names = {}, {}, {}
    if not overflow then
      for _, e in ipairs(cookies) do
        own[#own + 1] = e
        own_names[e.name] = true
        if not e.gone and not e.rejected and e.eligible then own_ids[e.id] = e end
      end
    end
    return {
      untrusted = true,
      ids = own_ids,
      names = own_names,
      fresh = own,
      overflow = overflow,
      stale = reason == "stale" and 1 or 0,
      unordered = reason == "unordered" and 1 or 0,
    }
  end
  -- The flow that last changed anything of a name (`unchanged_since`).
  local stamp = { fid, at }
  for id, e in pairs(known.ids) do
    -- A cookie past its end of life is gone from the browser.
    if type(e) ~= "table" or (e.exp ~= nil and (now == nil or now >= e.exp)) then
      known.ids[id] = nil
      if type(e) == "table" and known.names[e.name] then known.names[e.name] = stamp end
      count = count - 1
      changed = true
    end
  end
  if overflow then
    -- Part of what this response set was not read, so nothing can be said
    -- about what changed: forget every remembered identity of the host and
    -- remember none of this response's.
    known.ids = {}
    for name in pairs(known.names) do known.names[name] = stamp end
    count = 0
    changed = true
    cookies = {}
  end
  for _, e in ipairs(cookies) do
    fresh[#fresh + 1] = e
    if not known.names[e.name] then
      if names >= MAX_NAMES then
        -- Too many names: stop tracking the host (fail closed for the rest
        -- of the run) rather than let the value grow without bound.
        DISABLED[key] = "bound"
        save(key, { overflowed = true })
        return bound
      end
      names = names + 1
      changed = true
    end
    known.names[e.name] = stamp
    if e.gone and not e.rejected then
      -- A deletion removes exactly that identity.
      if known.ids[e.id] ~= nil then
        known.ids[e.id] = nil
        count = count - 1
        changed = true
      end
    elseif e.rejected or not e.eligible then
      -- The browser stores nothing for it, or it cannot be shown to cover
      -- anything: never remembered as a cover, and it replaces (removes)
      -- an identity of the same key.
      if known.ids[e.id] ~= nil then
        known.ids[e.id] = nil
        count = count - 1
        changed = true
      end
    elseif known.ids[e.id] == nil and count >= MAX_IDS then
      -- An eligible identity that cannot be tracked: whatever the host
      -- remembers is no longer the whole set. Same as too many names.
      DISABLED[key] = "bound"
      save(key, { overflowed = true })
      return bound
    elseif known.ids[e.id] == nil then
      known.ids[e.id] = e
      count = count + 1
      changed = true
    elseif known.ids[e.id] ~= nil then
      known.ids[e.id] = e
      changed = true
    end
  end
  -- A flow that sets or removes anything advances the high-water mark.
  if (#cookies > 0 or changed) and (fid > known.hw or at > known.hwk) then
    known.hw = math.max(fid, known.hw)
    known.hwk = math.max(at, known.hwk)
    changed = true
  end
  if changed and not save(key, known) then return off end
  return { ids = known.ids, names = known.names, fresh = fresh, overflow = overflow, stale = stale }
end

-- The host's state plus `own`: the session cookies THIS response sets as a
-- browser ends up with them (the last line of each identity wins), read
-- whatever became of the stored state. They are this flow's own evidence, so
-- an uncovered one is a finding even when the stored state is unknown or
-- unwritable (`uncovered_in_use`). Only when every Set-Cookie line was read:
-- a line past the cap may replace or delete one that was read, so a read
-- prefix proves nothing (a bound never makes a finding).
local function samesite_state(flow, resp)
  local state = samesite_state_of(flow, resp)
  local last, own = {}, {}
  local cookies, overflow = set_cookies(flow, resp)
  if overflow then cookies = {} end
  for _, e in ipairs(cookies) do
    if last[e.id] == nil then own[#own + 1] = e.id end
    last[e.id] = e
  end
  for i, id in ipairs(own) do own[i] = last[id] end
  state.own = own
  return state
end

-- Where a form posts, as { scheme, host, port, path }, or nil when it cannot
-- be told for certain (then nothing is covered). Handles absolute,
-- scheme-relative, absolute-path and relative actions, an empty action, and
-- dot segments; refuses what a browser reads differently from this parser
-- (backslashes, controls, an encoded dot, user info, a scheme that is not
-- http or https).
local function remove_dots(path)
  local out, n = {}, 0
  local trailing = false
  local len = #path
  local i = 2
  while i <= len + 1 do
    local j = path:find("/", i, true) or (len + 1)
    local seg = path:sub(i, j - 1)
    local last = j == len + 1
    if seg == "." then
      trailing = last
    elseif seg == ".." then
      if n > 0 then
        out[n] = nil
        n = n - 1
      end
      trailing = last
    elseif seg == "" and last then
      trailing = n > 0
    else
      n = n + 1
      out[n] = seg
      trailing = false
    end
    i = j + 1
  end
  local p = "/" .. table.concat(out, "/")
  if trailing and p ~= "/" then p = p .. "/" end
  return p
end

local DEFAULT_PORT = { http = 80, https = 443 }

local function split_authority(authority, scheme)
  if authority:find("@", 1, true) then return nil end
  local host, port
  if authority:sub(1, 1) == "[" then
    host, port = authority:match("^(%[[^%]]*%])(.*)$")
    if not host then return nil end
    if port ~= "" then port = port:match("^:(%d*)$") end
    if port == nil then return nil end
  else
    host, port = authority:match("^([^:]*):?(.*)$")
    if port ~= "" and not port:match("^%d+$") then return nil end
  end
  if host == "" then return nil end
  local number = port ~= "" and tonumber(port) or DEFAULT_PORT[scheme]
  return (host:lower():gsub("%.$", "")), number
end

local function request_origin(flow)
  local scheme = tostring(flow.request.scheme):lower()
  local path = (flow.request.path or "/"):match("^[^?#]*")
  if path:sub(1, 1) ~= "/" then path = "/" end
  return {
    scheme = scheme,
    host = jar_host(flow),
    port = tonumber(flow.request.port) or DEFAULT_PORT[scheme],
    path = path,
  }
end

local function resolve_action(page, action)
  if type(action) ~= "string" or #action > 2048 then return nil end
  if page.path:find("[%c\\]") or page.path:lower():find("%%2e", 1) then return nil end
  if action:find("[%c\\]") or action:lower():find("%%2e", 1) then return nil end
  if page.scheme ~= "http" and page.scheme ~= "https" then return nil end
  local out = { scheme = page.scheme, host = page.host, port = page.port }
  local rest = action
  local scheme = action:match("^(%a[%w+.%-]*):")
  if scheme then
    scheme = scheme:lower()
    if (scheme ~= "http" and scheme ~= "https") or action:sub(#scheme + 2, #scheme + 3) ~= "//" then
      return nil
    end
    out.scheme = scheme
    rest = action:sub(#scheme + 2)
  end
  if rest:sub(1, 2) == "//" then
    local authority = rest:match("^//([^/?#]*)")
    local host, port = split_authority(authority, out.scheme)
    if not host then return nil end
    out.host, out.port = host, port
    rest = rest:sub(#authority + 3)
    local path = rest:match("^[^?#]*")
    out.path = path == "" and "/" or remove_dots(path)
  else
    local path = rest:match("^[^?#]*")
    if path == "" then
      out.path = page.path
    elseif path:sub(1, 1) == "/" then
      out.path = remove_dots(path)
    else
      out.path = remove_dots((page.path:match("^(.*/)") or "/") .. path)
    end
  end
  return out
end

-- Is the form's session covered by SameSite? nil when there is no session
-- cookie to talk about; false unless the answer is unambiguous.
--
-- The cookies that matter are those this response sets that apply to the
-- form's target and those the request sent (by name). For each name, every
-- identity that applies to the form (host, path prefix; a Secure cookie only
-- on an https form; accepted, see `set_cookies`; not rejected, deleted or
-- expired) must be covered for the form's method:
-- Lax or Strict for a POST, Strict for a GET (Lax rides on a cross-site
-- GET). Two identities of one name, a name known only under other paths, or
-- a cookie that is deleted or rejected, is ambiguous and covers nothing.
-- An overflowed response (more Set-Cookie than were read) or a host whose
-- state could not be kept (too many names, a failed write) covers nothing.
-- Cover is considered only for an action on the page's own origin whose path
-- is the page's or an ancestor of it (`resolve_action`): then every cookie
-- that applies to the action also applied to the page request, whose Cookie
-- header is the complete set.
-- A sent name is covered only by its one remembered identity AND only when
-- the request carries exactly one pair of that name whose value hashes to
-- the identity's (a name alone never identifies a cookie).
local form_cover_seen

-- A flow whose place in the order cannot be trusted (`untrusted`: below the
-- high-water id, or out of order) is judged on its own request and response
-- only. It may pass (its own Set-Cookie covers the form) or be unjudged (no
-- session at all), but "not covered" would rest on the stored state it may
-- not use: that is a bound, so coverage only, never a finding.
local function form_cover(state, flow, form, is_get)
  local covered, why = form_cover_seen(state, flow, form, is_get)
  if state.untrusted and covered == false then return false, why or "unproven" end
  return covered, why
end

-- Positive evidence that the form is NOT covered: a session cookie that is
-- provably in the browser's jar for this action, whose SameSite mode lets it
-- ride along with a cross-site request of the form's method. Provably in the
-- jar means one of two things: this very response sets it (`own`: live,
-- eligible, not rejected, whatever became of the stored state), or it is a
-- remembered identity and the page request sent exactly one pair of that
-- name with the identity's value. It must apply to the action (path, Secure,
-- Domain, life). Only this is a finding; every other reason cover cannot be
-- shown is coverage (bn-g3fx: absence of proof from an incomplete view of
-- the jar is never a finding).
local function uncovered_in_use(state, flow, sent, target, https, is_get)
  local now = flow_time(flow)
  local host = jar_host(flow)
  local function rides(e)
    return path_matches(e.path, target) and e.eligible and not e.rejected and not e.gone
      and (https or not e.secure)
      and (e.exp == nil or (now ~= nil and now < e.exp))
      and (e.domain == "" or domain_matches(host, e.domain))
      and ((is_get and e.mode ~= "strict") or (not is_get and e.mode == "none"))
  end
  for _, e in ipairs(state.own or {}) do
    if rides(e) then return true end
  end
  if not sent then return false end
  for _, e in pairs(state.ids) do
    if rides(e) then
      local pair = sent[e.name]
      if pair and pair.n == 1 and pair.h ~= nil and pair.h == e.vh then return true end
    end
  end
  return false
end

-- true (covered), nil (not judged: no session in play), false (positive
-- evidence of no cover: a finding), or false plus a reason word (cover
-- cannot be shown: coverage, never a finding). "bound" is a cap or an
-- unavailable memory; "unproven" is a jar this check cannot see whole.
form_cover_seen = function(state, flow, form, is_get)
  local sent, sent_order, sent_overflow = request_cookies(flow)
  local off = state.disabled or state.overflow
  -- No session cookie in play at all (none sent, none set here, none
  -- remembered for the host): nothing rides along with a forged request, so
  -- the form is not judged (a site without sessions has no CSRF to cover).
  if not off and not sent_overflow and #sent_order == 0 and #state.fresh == 0
    and #(state.own or {}) == 0 and next(state.ids) == nil then
    return nil
  end
  -- An action too long to read says nothing: a bound, not a verdict.
  if type(form.action) == "string" and #form.action > 2048 then return false, "bound" end
  local page = request_origin(flow)
  local act = resolve_action(page, form.action)
  -- An action that cannot be told, or on another origin, may take cookies
  -- this check never saw: nothing is shown either way.
  local same = act and act.scheme == page.scheme and act.host == page.host and act.port == page.port
  local https = same and act.scheme == "https"
  -- A remembered identity is matched to a sent pair only from a Cookie header
  -- read whole and a stored state that is known.
  if same and uncovered_in_use(state, flow, not (off or sent_overflow) and sent or nil,
      act.path, https, is_get) then
    return false
  end
  -- Unknown, overflowed or unwritable state, or a Cookie header with pairs
  -- that were not read: cover cannot be shown.
  if off then return false, (state.bound or state.overflow) and "bound" or "unproven" end
  if sent_overflow then return false, "bound" end
  if not same then return false, "unproven" end
  local target = act.path
  -- Cover is proven only for an action every cookie of the page request
  -- applies to: the page itself or an ancestor directory of it. A child path
  -- may take a cookie the page request never carried.
  if not path_matches(act.path, page.path) then return false, "unproven" end
  local names, order = {}, {}
  local function want(name)
    if not names[name] then
      names[name] = true
      order[#order + 1] = name
    end
  end
  for _, e in ipairs(state.fresh) do want(e.name) end
  local unknown = false
  for _, name in ipairs(sent_order) do
    if state.names[name] then
      want(name)
    else
      -- A session-like cookie this check never saw set.
      unknown = true
    end
  end
  local now = flow_time(flow)
  local considered = false
  for _, name in ipairs(order) do
    local applying, rejected = {}, false
    for _, e in pairs(state.ids) do
      if e.name == name and path_matches(e.path, target) and e.eligible and (https or not e.secure)
        and (e.exp == nil or (now ~= nil and now < e.exp)) then
        -- Revalidated here: a remembered entry whose Domain the host is not
        -- under, or that was ever marked rejected, fails closed.
        if e.rejected or (e.domain ~= "" and not domain_matches(jar_host(flow), e.domain)) then
          rejected = true
        end
        applying[#applying + 1] = e
      end
    end
    local stray = false
    for _, e in ipairs(state.fresh) do
      if e.name == name and e.rejected then rejected = true end
      if e.name == name and not e.gone then
        -- Set here, live, but not for this form's path: a session exists that we cannot place.
        stray = true
        -- A live cookie of this name that applies to the form but is not
        -- tracked (ineligible: its acceptance or lifetime cannot be shown)
        -- may ride along with the one we know: nothing is provable.
        if not state.ids[e.id] and not e.rejected and path_matches(e.path, target) then
          return false, "unproven"
        end
      end
    end
    if rejected or #applying > 1 then return false, "unproven" end
    if #applying == 0 and stray then return false, "unproven" end
    if #applying == 1 and sent[name] then
      -- The cookie in use must be provably this identity: the only pair of
      -- that name, with the value this identity was set with. A same-name
      -- cookie of another Domain or Path would ride along in the same field.
      -- A fresh, exact replacement set by THIS response is the cookie the
      -- form will submit: the browser applies it before the form is used,
      -- so the request's old value is not compared against it.
      local replaced = false
      for _, f in ipairs(state.fresh) do
        if f.id == applying[1].id and f.vh == applying[1].vh and f.eligible
          and not f.rejected and not f.gone then
          replaced = true
        end
      end
      local pair = sent[name]
      if pair.n ~= 1 then return false, "unproven" end
      if not replaced and (pair.h == nil or pair.h ~= applying[1].vh) then return false, "unproven" end
    end
    if #applying == 1 then
      considered = true
      local mode = applying[1].mode
      if is_get and mode ~= "strict" then return false, "unproven" end
      if not is_get and mode == "none" then return false, "unproven" end
    elseif sent[name] then
      -- The request sent this name but no identity we know applies: the
      -- cookie in use is not the one we saw. Never guess it covered.
      return false, "unproven"
    end
  end
  -- A sent session cookie that was never seen set (for instance one set
  -- through another port of the host before this check ran) is never
  -- covered, and never left unjudged: its mode is unknown, so coverage.
  if unknown then return false, "unproven" end
  if not considered then return nil end
  -- A remembered cookie of another name that applies to the action and is
  -- not covered: the request did not send it, but the jar is not proven to
  -- lack it.
  for _, e in pairs(state.ids) do
    if not names[e.name] and path_matches(e.path, target) and e.eligible and (https or not e.secure)
      and (e.exp == nil or (now ~= nil and now < e.exp))
      and ((is_get and e.mode ~= "strict") or (not is_get and e.mode == "none")) then
      return false, "unproven"
    end
  end
  return true
end

local TOKEN_WORDS = { "csrf", "xsrf", "forgery", "authenticity", "nonce" }

local function token_name(name, hidden)
  local lower = name:lower()
  for _, w in ipairs(TOKEN_WORDS) do
    if lower:find(w, 1, true) then return true end
  end
  if hidden and lower:find("token", 1, true) then return true end
  return false
end

local function header_token(resp)
  for _, h in ipairs({ "x-csrf-token", "x-xsrf-token", "csrf-token", "x-csrftoken" }) do
    if resp.headers:get(h) ~= nil then return true end
  end
  return false
end

-- Is a page-level token declared? true / false, or nil when the answer is
-- unknown (the selector failed or reached the HTML API's bound before a token
-- was seen): coverage is noted, and the caller reports nothing.
local function page_token(doc, view)
  local ok, metas = pcall(doc.select, doc, "meta[name]")
  if not ok or type(metas) ~= "table" then
    view:note("meta-select")
    return nil
  end
  for _, m in ipairs(metas) do
    local name = m:attr("name")
    if name and token_name(name, true) then return true end
  end
  if metas.truncated then
    view:note("meta-bound")
    return nil
  end
  return false
end

local function host_of(url)
  local authority = url:lower():match("^%a[%w+.%-]*://([^/?#]*)")
  if not authority then return nil end
  authority = authority:gsub("^.*@", "")
  return authority:match("^%[([^%]]+)%]") or authority:match("^([^:]+)")
end

-- The part of `skip` that needs no field: the method, the action and the
-- words of the form's own attributes.
local function skip_by_action(form, request_host)
  local is_get = form.method == "get" or form.method == nil or form.method == ""
  if form.method ~= "post" and not is_get then return true end
  if type(form.action) ~= "string" then return true end
  local fh = host_of(form.action)
  if fh and fh ~= request_host:lower() then return true end
  -- No word skips here: a GET form is judged only when it sets a password
  -- (`skip`), and one that does is judged whatever its action is called.
  return false
end

-- The fields of `form` are all there (the parser did not cut them and the
-- local cap holds): only then may a field decide anything.
local function fields_complete(form)
  return form.fields_truncated ~= true and type(form.fields) == "table" and #form.fields <= MAX_FIELDS
end

-- Why a form is not judged, or nil when it is state-changing. Second
-- result: "get" when the form is a GET form that changes state. A GET form
-- with a password field is one (DVWA's password change, bn-g3fx): a form
-- that reads data has no reason to send a password, and a request that
-- changes a password must not be a link. The password also lands in the
-- URL, which is a finding of its own that this check does not make.
-- Only for a form whose field set is complete (`fields_complete`).
local function skip(form, request_host)
  local is_get = form.method == "get" or form.method == nil or form.method == ""
  if skip_by_action(form, request_host) then return true end
  local passwords, fields = 0, 0
  for _, f in ipairs(form.fields) do
    fields = fields + 1
    if f.kind == "password" then passwords = passwords + 1 end
  end
  if fields == 0 then return true end
  if is_get then
    -- Only a GET form that takes a password: it changes state or logs in
    -- through a link. A login form (one password) is not a forgery target.
    if passwords >= 2 then return false, "get" end
    return true
  end
  if passwords == 1 then return true end
  return false
end

local function protected(form)
  for _, f in ipairs(form.fields) do
    if type(f.name) == "string" and token_name(f.name, f.hidden or f.kind == "hidden") then
      return true
    end
  end
  return false
end

-- The path of a form's action, without query or fragment (they can carry a
-- token), printable and bounded.
local function action_path(action)
  local path = action:match("^%a[%w+.%-]*://[^/?#]*(/[^?#]*)") or "/"
  return clean(path, 120)
end

t.check.passive{
  id = "csrf.form-no-token",
  title = "A state-changing form has no anti-forgery token",
  severity = "low",
  confidence = "tentative",
  description = "A page offers a form that POSTs to this site (or a GET form that sets a password, which is worse: the change is a link), carries no field that looks like an anti-forgery token, and the session cookie it relies on is not covered by SameSite (Lax or Strict for a POST form, Strict for a GET form). A page on another site could then submit the form with the visitor's cookies. Judged from the page and the cookies of one response: the server may check an Origin header, a custom header or a token the page's script adds, which a passive check cannot see.",
  remediation = "Put a per-session anti-forgery token in every state-changing form and verify it on the server, and set SameSite=Lax (Strict for a state change by GET) on the session cookie.",
  run = function(flow)
    -- Remember the SameSite state of every session cookie the host sets,
    -- on any response: the page with the form may come later.
    local any = flow.response
    -- (One write per response: the state read here is the one used below.)
    local state
    if any and any.headers:get("set-cookie") ~= nil then state = samesite_state(flow, any) end
    local resp, body = document(flow)
    if not resp then return nil end
    -- Complete only if the engine gave the whole body, this read did not cut
    -- it, the parser cut nothing and no local cap was reached; a form that
    -- cannot be judged whole is never skipped, nor called safe, from a part.
    local view = complete.view(resp)
    if not body then
      -- Not read at all, or cut to nothing: a token in a header still decides.
      if header_token(resp) then return nil end
      return view:finish(nil)
    end
    -- Any local cut notes incomplete, full stop: a form may span the boundary
    -- and be judged from the part before it (no attempt is made to prove it
    -- does not).
    if #body > MAX_BODY then
      body = body:sub(1, MAX_BODY)
      view:note("read-cut")
    end
    if not body:find("<[Ff][Oo][Rr][Mm]") then return view:finish(nil) end
    if header_token(resp) then return nil end
    local base = ("%s://%s:%s%s"):format(
      flow.request.scheme or "http",
      flow.request.host,
      tostring(flow.request.port or 80),
      flow.request.path or "/"
    )
    local ok, doc = pcall(t.html.parse, body, base)
    if not ok then
      ok, doc = pcall(t.html.parse, body)
      if not ok then
        view:note("parse-failed")
        return view:finish(nil)
      end
    end
    if doc.cut ~= nil then
      -- The parser stopped inside the page: a form may be cut open and a token
      -- may be past the cut, so nothing is judged from a part.
      view:note("parser-cut")
      return view:finish(nil)
    end
    local has_token = page_token(doc, view)
    if has_token then return nil end
    if has_token == nil then return view:finish(nil) end
    local ok_forms, forms = pcall(doc.forms, doc)
    if not ok_forms or type(forms) ~= "table" then
      view:note("parser-budget")
      return view:finish(nil)
    end
    view:parsed_list(forms, "forms-truncated")
    if #forms > MAX_FORMS then view:note("form-cap") end
    local bad, gets = {}, 0
    for i, form in ipairs(forms) do
      if i > MAX_FORMS then break end
      if skip_by_action(form, flow.request.host) then
        -- decided by the form's own attributes: no field is needed
      elseif not fields_complete(form) then
        view:note("field-cap")
      else
        local skipped, kind = skip(form, flow.request.host)
        if not skipped and not protected(form) then
          bad[#bad + 1] = form
          if kind == "get" then gets = gets + 1 end
        end
      end
    end
    if #bad == 0 then return view:finish(nil) end
    -- Cookie facts last: they touch t.store.
    state = state or samesite_state(flow, resp)
    if (state.stale or 0) > 0 then view:note("stale-cookie-state") end
    if (state.unordered or 0) > 0 then view:note("cookie-order-unknown") end
    -- Each form against the cover that matters to its method and target.
    local open, open_gets, judged = {}, 0, false
    for _, form in ipairs(bad) do
      local is_get = form.method ~= "post"
      local covered, why = form_cover(state, flow, form, is_get)
      if why then
        view:note(why == "bound" and "cookie-bound" or "cookie-unproven")
        covered = nil
      end
      if covered ~= nil then judged = true end
      if covered == false then
        open[#open + 1] = form
        if is_get then open_gets = open_gets + 1 end
      end
    end
    if not judged or #open == 0 then return view:finish(nil) end
    bad, gets = open, open_gets
    local listed = {}
    for i, form in ipairs(bad) do
      if i > 5 then break end
      listed[#listed + 1] = {
        action_path = action_path(form.action),
        fields = #form.fields,
      }
    end
    -- "No token" is ABSENCE evidence: a page-level token (a meta tag, a
    -- header) or the rest of a form may sit in the part that was not seen.
    -- From an incomplete view (any cut, parser stop or cap) it is coverage
    -- only, never the finding.
    if not view:complete() then return view:finish(nil) end
    return view:attach({
      point = "response-body:form",
      detail = {
        problem = gets == #bad
            and "a GET form that changes a password, with no anti-forgery token and no SameSite cover"
          or "a state-changing form with no anti-forgery token and no SameSite cover",
        forms_without_token = #bad,
        get_forms = gets,
        forms = listed,
        session_cookie_samesite = "none seen",
        example_path = clean(flow.request.path, 200),
      },
    })
  end,
}
