-- Active check: exposed files and admin paths (bn-1455, plan 3.3).
--
-- A short FIXED list of file names that should never be served (a Git
-- repository, an .env, an archive or dump, a source backup, a key, a
-- diagnostic page) and a few admin paths. It is not a wordlist: finding
-- unknown paths is the content-discovery fuzz preset's job. This check asks
-- for each name once, in one directory, and recognises a file only by its OWN
-- SHAPE: `ref: refs/` for .git/HEAD, `KEY=value` lines for an .env, archive
-- magic for a backup, a dump's first lines, a PEM header, and so on. A 200 is
-- never proof.
--
-- WHERE IT RUNS. It is registered at the `path` point class and acts only at
-- the LAST path segment of a GET endpoint that is a file path (not one that
-- ends in "/"): the list is written there, so `/shop/cart` is asked for
-- `/shop/.git/HEAD`, `/shop/.env`, and so on. It declares `last_segment`, so
-- the planner gives it that segment alone (bn-36jp); at any other segment
-- it would return at once and send nothing. The planner also plans it once
-- per directory, origin, session and kept request bytes (bn-8ejx): another
-- endpoint with all of them the same is skipped `directory-covered`.
--
-- SOFT 404. Before the list it asks for two random names (one plain, one
-- ending in .zip). A site that answers 200 to everything, a login page for
-- every path, or a challenge, has no file shape for the list to match; and a
-- recognised file whose answer is the same as a random name's is dropped. A
-- probe that is refused, challenged or a 5xx / 429 ends the run: the site
-- cannot be judged now.
--
-- EVIDENCE. A finding needs: status 200 and the file's shape in the body,
-- an answer that differs from every 200 random-name answer, and a second
-- request for the same name that shows the same shape. The finding is
-- "firm" when the shape is strong and the second request confirms it;
-- "tentative" for a weak shape (an admin page) or when the second request
-- could not be made (the ceiling, a refusal, a challenge). One odd answer,
-- a second answer that is not the file, is never a finding.
--
-- SENDS. GET only, at most the declared ceiling per run: 10 in quick, 40 in
-- standard and 120 in thorough, the two random names and each confirmation
-- included. The list is in priority order, so quick asks for the first 8
-- names and thorough for all 118. A refusal of any kind ends the run and is
-- never retried, so a run past its ceiling stops at the first refused send.
--
-- SECRETS. A found file's content is never copied. An .env finding names
-- its KEYS (letters, digits, "_" and "."), counts them and shows the masked
-- shape `KEY=****`; every other finding says the kind, the format and the
-- byte count. No value, no line, no key material reaches a title, a detail
-- or a note. (The masking helpers of the passive secrets pack are local to
-- that file, so the few lines needed are here.)
--
-- RETEST. detail.verify is a response rule (the `flows minimise --keep`
-- grammar) that is true while the file is still served: status 200 and the
-- file's shape in the body, or for a binary file (the grammar cannot read
-- one) a 200 whose type is not HTML, or a bare 200 when it was served as
-- HTML.
--
-- Hostile text: only the first 16 KiB of a body is searched, by linear-time
-- matching; a text file that was cut at the context's cap is not a file.

local t = require("teapot")
local re = t.util.re

-- The most of a body that is searched for a text signature.
local HEAD = 16384
-- Most key names an .env finding lists, and the longest.
local MAX_NAMES = 50
-- Reports one run makes at most (the context allows 16).
local MAX_REPORTS = 8

-- Two names no site has. Not secret: the point is that nobody serves them.
local SOFT = { "tpt-nf-4f9a2c7e", "tpt-nf-81d03b5a.zip" }

local function clean(s, max)
  if s == nil then return nil end
  s = tostring(s):gsub("[^ -~]", "?")
  return s:sub(1, max or 200)
end

-- A text signature in the head of the body.
local function has(pattern, head)
  return re.find(pattern, head) ~= nil
end

-- The filter grammar delimits a regex with "/": a "/" inside one is written
-- as the escape \x2f, which the regex reads as the same byte.
local function dotted(pattern)
  return (pattern:gsub("/", "\\x2f"))
end

local function binary_verify(r)
  -- What `type:` of the filter looks at, all up to the first `;`, and not the
  -- media type alone: the rule must hold for this very answer.
  local ct = (r:header("content-type") or ""):lower():match("^[^;]*")
  if ct ~= "" and not ct:find("html", 1, true) then
    return "status:200 not type:html"
  end
  -- Served as HTML: the grammar cannot read a binary body, so only the
  -- status is left (a retest that still gets a 200 says `reproduces`).
  return "status:200"
end

-- A kind recognised by one text pattern. `pattern` is also the retest rule
-- (so it holds no "/"). `text` kinds are files a person reads: a body cut at
-- the cap is not one of them.
local function by_pattern(spec)
  return {
    title = spec.title,
    severity = spec.severity,
    strong = spec.strong ~= false,
    text = true,
    match = function(_, head)
      if has(spec.pattern, head) then
        return { format = spec.format }
      end
      return nil
    end,
    verify = function()
      return "status:200 res.body~/" .. dotted(spec.pattern) .. "/"
    end,
  }
end

local KINDS = {}

-- Git: a repository's own files. Each form has its own shape.
local GIT_FORMS = {
  { format = "head", pattern = [[^ref: refs/[A-Za-z0-9._/-]{1,200}\s*$]] },
  { format = "config", pattern = [[(?m)^\[core\]\s*$]], also = "repositoryformatversion",
    rule = [[repositoryformatversion\s*=]] },
  { format = "id", pattern = [[^[0-9a-f]{40}\s*$]] },
  { format = "packed-refs", pattern = [[^# pack-refs with:]] },
  { format = "log", pattern = [[^[0-9a-f]{40} [0-9a-f]{40} ]] },
}
KINDS.git = {
  title = "Exposed Git repository",
  severity = "high",
  strong = true,
  text = false,
  match = function(body, head)
    if body:sub(1, 4) == "DIRC" and #body >= 12 then
      return { format = "index", binary = true }
    end
    for _, form in ipairs(GIT_FORMS) do
      if has(form.pattern, head) and (not form.also or head:find(form.also, 1, true)) then
        return { format = form.format, pattern = form.rule or form.pattern }
      end
    end
    return nil
  end,
  verify = function(info, r)
    if info.binary then return binary_verify(r) end
    return "status:200 res.body~/" .. dotted(info.pattern) .. "/"
  end,
}

-- .env: KEY=value lines. Only names are kept, never a value.
local ASSIGN = [[^(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]{0,63})\s*=]]
KINDS.env = {
  title = "Exposed environment file",
  severity = "high",
  strong = true,
  text = true,
  match = function(_, head)
    if head:find("^%s*<") then return nil end
    local names, seen, assigned, other, lines = {}, {}, 0, 0, 0
    for m in re.gmatch([[(?m-u)^[^\r\n]+]], head) do
      lines = lines + 1
      -- Past the bound the rest is unread: never a finding from a part.
      if lines > 400 then return nil end
      local line = m[0]
      if not line:find("^%s*$") and not line:find("^%s*#") then
        local a = re.match(ASSIGN, line)
        if a then
          assigned = assigned + 1
          local name = a[1]
          if name and not seen[name] then
            seen[name] = true
            if #names < MAX_NAMES then names[#names + 1] = name end
          end
        else
          other = other + 1
        end
      end
    end
    if assigned >= 2 and other * 3 <= assigned then
      return { format = "dotenv", names = names, count = assigned, masked = "KEY=****" }
    end
    return nil
  end,
  verify = function()
    return [[status:200 res.body~/(?m)^(?:export\s+)?[A-Za-z_][A-Za-z0-9_.]{0,63}\s*=/]]
  end,
}

-- Archives: the format's magic at the start of the body.
local function archive_format(body)
  local b4 = body:sub(1, 4)
  if b4 == "PK\3\4" or b4 == "PK\5\6" then return "zip" end
  if body:sub(1, 2) == "\31\139" then return "gzip" end
  if body:sub(1, 3) == "BZh" and body:sub(4, 4):find("^%d") and #body >= 10 then return "bzip2" end
  if body:sub(1, 6) == "7z\188\175\39\28" then return "7z" end
  if body:sub(1, 6) == "Rar!\26\7" then return "rar" end
  if body:sub(1, 6) == "\253" .. "7zXZ\0" then return "xz" end
  if body:sub(258, 262) == "ustar" then return "tar" end
  return nil
end
KINDS.archive = {
  title = "Exposed backup archive",
  severity = "high",
  strong = true,
  text = false,
  match = function(body)
    local format = archive_format(body)
    if format then return { format = format, binary = true } end
    return nil
  end,
  verify = function(_, r) return binary_verify(r) end,
}

-- Binary files with a fixed header.
KINDS.sqlite = {
  title = "Exposed SQLite database",
  severity = "high",
  strong = true,
  text = false,
  match = function(body)
    if body:sub(1, 16) == "SQLite format 3\0" then return { format = "sqlite3", binary = true } end
    return nil
  end,
  verify = function(_, r) return binary_verify(r) end,
}
KINDS.dsstore = {
  title = "Exposed .DS_Store file",
  severity = "low",
  strong = true,
  text = false,
  match = function(body)
    if body:sub(1, 8) == "\0\0\0\1Bud1" then return { format = "ds-store", binary = true } end
    return nil
  end,
  verify = function(_, r) return binary_verify(r) end,
}

KINDS.sql = by_pattern{
  title = "Exposed database dump",
  severity = "high",
  format = "sql-dump",
  pattern = [[(?m)^(?:-- (?:MySQL|PostgreSQL|SQLite) |-- Dumping data|CREATE TABLE |INSERT INTO |DROP TABLE IF EXISTS |PRAGMA foreign_keys)]],
}
-- A dump is read by people but is large: a body cut at the cap is still one.
KINDS.sql.text = false

KINDS.svn = by_pattern{
  title = "Exposed Subversion metadata",
  severity = "medium",
  format = "svn-entries",
  pattern = [[^\d{1,3}\s*\ndir\s*\n]],
}
KINDS.hg = by_pattern{
  title = "Exposed Mercurial metadata",
  severity = "medium",
  format = "hg-requires",
  pattern = [[(?m)^(?:revlogv1|store|fncache|dotencode|generaldelta)\s*$]],
}
KINDS.htpasswd = by_pattern{
  title = "Exposed password file",
  severity = "high",
  format = "htpasswd",
  pattern = [[(?m)^[A-Za-z0-9._@-]{1,64}:(?:\$apr1\$|\$2[aby]\$|\{SHA\}|\$1\$|\$5\$|\$6\$)]],
}
-- Source served as text: the server did not run it.
KINDS.php = by_pattern{
  title = "Exposed source backup",
  severity = "high",
  format = "php-source",
  pattern = [[^\s{0,16}<\?(?:php|=)]],
}
KINDS.key = by_pattern{
  title = "Exposed private key file",
  severity = "critical",
  format = "pem-private-key",
  pattern = [[-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----\s*[A-Za-z0-9+/=:, -]{8,}]],
}
KINDS.gitcred = by_pattern{
  title = "Exposed Git credentials file",
  severity = "critical",
  format = "git-credentials",
  pattern = [[(?m)^https?://[^/\s:@]{1,64}:[^/\s@]{1,128}@]],
}
KINDS.npmrc = by_pattern{
  title = "Exposed package manager credentials",
  severity = "high",
  format = "npmrc",
  pattern = [[(?m)^(?://[^\s=]{1,100}:)?_(?:authToken|auth|password)\s*=]],
}
KINDS.docker = by_pattern{
  title = "Exposed Docker client configuration",
  severity = "high",
  format = "docker-config",
  pattern = [["auths"\s*:\s*\{]],
}
KINDS.aws = by_pattern{
  title = "Exposed cloud credentials file",
  severity = "critical",
  format = "aws-credentials",
  pattern = [[(?m)^aws_access_key_id\s*=]],
}
KINDS.phpinfo = by_pattern{
  title = "Exposed phpinfo page",
  severity = "medium",
  format = "phpinfo",
  pattern = [[phpinfo\(\)|<h1 class="p">PHP Version]],
}
KINDS.serverstatus = by_pattern{
  title = "Exposed server status page",
  severity = "medium",
  format = "server-status",
  pattern = [[Apache Server (?:Status|Information) for]],
}
KINDS.actuator = by_pattern{
  title = "Exposed application environment endpoint",
  severity = "high",
  format = "actuator-env",
  pattern = [["(?:propertySources|systemProperties)"\s*:]],
}
KINDS.elmah = by_pattern{
  title = "Exposed error log page",
  severity = "medium",
  format = "error-log",
  pattern = [[Error Log for|Application Trace for]],
}
KINDS.console = by_pattern{
  title = "Exposed debug console",
  severity = "high",
  format = "debug-console",
  pattern = [[Interactive Console]],
}
KINDS.listing = by_pattern{
  title = "Exposed directory listing",
  severity = "medium",
  format = "directory-listing",
  pattern = [[(?i)<title>Index of /]],
}

-- Admin paths: a page's own shape, never the status. Weak, so "tentative".
-- `pattern` is also the retest rule: a filter reads the page as text, and takes
-- no pattern on bytes. `page` is the same for a page in any charset: a
-- character, or a byte that is none.
local ADMIN_FORMS = {
  {
    format = "phpmyadmin",
    pattern = [[(?i)<title>[^<]{0,80}phpMyAdmin]],
    page = [[(?i)<title>(?:[^<]|(?-u:[^<])){0,80}phpMyAdmin]],
  },
  {
    format = "adminer",
    pattern = [[(?i)<title>[^<]{0,80}adminer]],
    page = [[(?i)<title>(?:[^<]|(?-u:[^<])){0,80}adminer]],
  },
  { format = "wordpress-login", pattern = [[id="user_login"]], page = [[id="user_login"]] },
}
local ADMIN_TITLE = { "admin", "login", "log in", "sign in", "console", "manager", "dashboard" }
local PASSWORD_INPUT = [[(?i)<input(?:[^>]|(?-u:[^>])){0,300}type\s*=\s*["']?password]]
local TITLE = [[(?is)<title(?:[^>]|(?-u:[^>])){0,100}>((?:[^<]|(?-u:[^<])){0,200})</title>]]
KINDS.admin = {
  title = "Exposed administration page",
  severity = "low",
  strong = false,
  text = true,
  match = function(_, head)
    for _, form in ipairs(ADMIN_FORMS) do
      if has(form.page, head) then
        return { format = form.format, pattern = form.pattern }
      end
    end
    if has(PASSWORD_INPUT, head) then
      local title = re.match(TITLE, head)
      local text = title and title[1] and title[1]:lower() or ""
      for _, word in ipairs(ADMIN_TITLE) do
        if text:find(word, 1, true) then
          return { format = "login-page", pattern = [[(?i)type\s*=\s*["']?password]] }
        end
      end
    end
    return nil
  end,
  verify = function(info)
    return "status:200 res.body~/" .. dotted(info.pattern) .. "/"
  end,
}

-- The list: {name relative to the directory, kind}, in priority order. The
-- first 8 are what `quick` asks for, the first 38 `standard`, all 118
-- `thorough` (each profile's ceiling less the two random names).
local LIST = {
  { ".git/HEAD", "git" },
  { ".env", "env" },
  { ".git/config", "git" },
  { "backup.zip", "archive" },
  { "backup.sql", "sql" },
  { ".svn/entries", "svn" },
  { ".DS_Store", "dsstore" },
  { ".htpasswd", "htpasswd" },
  -- standard
  { ".env.local", "env" },
  { ".env.production", "env" },
  { ".env.backup", "env" },
  { ".env.bak", "env" },
  { ".env.old", "env" },
  { ".env.dev", "env" },
  { "backup.tar.gz", "archive" },
  { "backup.tgz", "archive" },
  { "site.zip", "archive" },
  { "www.zip", "archive" },
  { "web.zip", "archive" },
  { "db.zip", "archive" },
  { "dump.sql", "sql" },
  { "db.sql", "sql" },
  { "database.sql", "sql" },
  { "wp-config.php.bak", "php" },
  { "wp-config.php.old", "php" },
  { "wp-config.php~", "php" },
  { "config.php.bak", "php" },
  { "id_rsa", "key" },
  { ".ssh/id_rsa", "key" },
  { ".git-credentials", "gitcred" },
  { ".git/index", "git" },
  { "admin", "admin" },
  { "administrator", "admin" },
  { "phpmyadmin/", "admin" },
  { "phpinfo.php", "phpinfo" },
  { "server-status", "serverstatus" },
  { "actuator/env", "actuator" },
  { ".aws/credentials", "aws" },
  -- thorough
  { ".git/logs/HEAD", "git" },
  { ".git/packed-refs", "git" },
  { ".git/ORIG_HEAD", "git" },
  { ".git/refs/heads/main", "git" },
  { ".git/refs/heads/master", "git" },
  { ".svn/wc.db", "sqlite" },
  { ".hg/requires", "hg" },
  { ".env.staging", "env" },
  { ".env.test", "env" },
  { ".env.save", "env" },
  { ".env.prod", "env" },
  { ".env.development", "env" },
  { ".env~", "env" },
  { "config.env", "env" },
  { "backup.tar", "archive" },
  { "backup.7z", "archive" },
  { "backup.rar", "archive" },
  { "backup.sql.gz", "archive" },
  { "backup.sql.zip", "archive" },
  { "backups.zip", "archive" },
  { "backup.tar.bz2", "archive" },
  { "backup/", "listing" },
  { "backups/", "listing" },
  { "old/", "listing" },
  { "bak/", "listing" },
  { ".git/", "listing" },
  { "public_html.zip", "archive" },
  { "html.zip", "archive" },
  { "htdocs.zip", "archive" },
  { "wwwroot.zip", "archive" },
  { "website.zip", "archive" },
  { "source.zip", "archive" },
  { "src.zip", "archive" },
  { "app.zip", "archive" },
  { "archive.zip", "archive" },
  { "dump.zip", "archive" },
  { "database.zip", "archive" },
  { "data.zip", "archive" },
  { "old.zip", "archive" },
  { "release.zip", "archive" },
  { "files.zip", "archive" },
  { "mysql.sql", "sql" },
  { "data.sql", "sql" },
  { "site.sql", "sql" },
  { "users.sql", "sql" },
  { "dump.sql.gz", "archive" },
  { "db.sqlite", "sqlite" },
  { "db.sqlite3", "sqlite" },
  { "database.sqlite", "sqlite" },
  { "data.db", "sqlite" },
  { "app.db", "sqlite" },
  { "wp-config.php.save", "php" },
  { "wp-config.php.orig", "php" },
  { "wp-config.php.txt", "php" },
  { "config.php.old", "php" },
  { "config.php~", "php" },
  { "config.inc.php.bak", "php" },
  { "configuration.php.bak", "php" },
  { "index.php.bak", "php" },
  { "index.php~", "php" },
  { "index.php.old", "php" },
  { ".htpasswd.bak", "htpasswd" },
  { "htpasswd", "htpasswd" },
  { "admin/.htpasswd", "htpasswd" },
  { "id_dsa", "key" },
  { "id_ed25519", "key" },
  { "id_ecdsa", "key" },
  { ".ssh/id_ed25519", "key" },
  { "private.key", "key" },
  { "server.key", "key" },
  { ".npmrc", "npmrc" },
  { ".docker/config.json", "docker" },
  { "info.php", "phpinfo" },
  { "server-info", "serverstatus" },
  { "elmah.axd", "elmah" },
  { "trace.axd", "elmah" },
  { "console", "console" },
  { "env", "actuator" },
  { "adminer.php", "admin" },
  { "wp-login.php", "admin" },
}

-- The last segment of a GET file path is the one place the list is written:
-- returns the directory, or nil where the check does nothing.
local function directory(ctx)
  local point = ctx.point
  if point == nil or point.class ~= "path" then return nil end
  local req = ctx.flow.request
  if req.method ~= "GET" then return nil end
  local path = req.path or ""
  if path:sub(-1) == "/" then return nil end
  local n = 0
  for segment in path:gmatch("[^/]+") do
    if segment == ".." then
      n = math.max(n - 1, 0)
    elseif segment ~= "." then
      n = n + 1
    end
  end
  local number = tonumber((point.name or ""):match("@(%d+)$"))
  if number == nil or number ~= n then return nil end
  return path:match("^(.*/)") or "/"
end

-- An answer a decision can rest on.
local function usable(r)
  if r.refused or r.blocked then return false end
  if r.class ~= "answered" or r.status == nil then return false end
  return r.status < 500 and r.status ~= 429
end

-- Whether `r` is what a random name already got (so it says nothing).
local function like_soft(ctx, softs, r)
  for _, s in ipairs(softs) do
    local different = ctx:differs(s, r)
    if not different then return true end
  end
  return false
end

-- What `r` is, if it is the file of `kind`: info or nil.
local function recognise(ctx, softs, kind, r)
  if r.class ~= "answered" or r.status ~= 200 or r.blocked then return nil end
  local body = r.body
  if body == nil or #body == 0 then return nil end
  if kind.text and r.truncated then return nil end
  -- A text file longer than the head that is looked at is judged from a
  -- part: never a finding from a part (docs/limits.md).
  if kind.text and #body > HEAD then return nil end
  local head = body:sub(1, HEAD)
  local info = kind.match(body, head)
  if info == nil then return nil end
  if like_soft(ctx, softs, r) then return nil end
  -- A site whose answer to a random name already has this shape (a login
  -- page that changes on each request) has nothing here to report.
  for _, s in ipairs(softs) do
    if s.body and kind.match(s.body, s.body:sub(1, HEAD)) then return nil end
  end
  return info
end

local function report(ctx, entry, kind, info, first, second, control, dir)
  local confirmed = second ~= nil and info.confirmed == true
  local evidence = { first }
  if confirmed then evidence[#evidence + 1] = second end
  evidence[#evidence + 1] = { control, role = "control" }
  local detail = {
    point = ctx.point.id,
    directory = clean(dir, 200),
    name = entry[1],
    kind = entry[2],
    format = info.format,
    status = first.status,
    bytes = first.length,
    confirmed = confirmed,
    verify = kind.verify(info, first),
  }
  if info.names then
    detail.names = info.names
    detail.count = info.count
    detail.masked = info.masked
  end
  ctx:report{
    -- One finding per file: the name is part of the finding's point id.
    point = entry[1],
    title = kind.title .. " (" .. entry[1] .. ")",
    severity = kind.severity,
    confidence = (confirmed and kind.strong) and "firm" or "tentative",
    detail = detail,
    evidence = evidence,
  }
end

t.check.active{
  id = "exposed.files",
  title = "Exposed file or admin path",
  severity = "high",
  confidence = "firm",
  description = "A file that should not be served (a Git repository, an environment file, a backup, a dump, a key, a diagnostic page) or an administration page answers in a directory of the site, recognised by its own content and not by the status. The finding names the kind and size, never the content.",
  remediation = "Remove the file from the web root or deny it in the server's configuration, and rotate any secret it held. Keep administration pages off the public site or behind a network control.",
  profile = "quick",
  points = { "path" },
  payloads = { quick = 10, standard = 40, thorough = 120 },
  -- bn-36jp: NOT gated on the probe stage: whether a file is served in the
  -- directory has nothing to do with how the page's own last segment
  -- reacts (a single-page app answers every path alike and still serves a
  -- forgotten .git).
  -- bn-36jp: it acts only at the last path segment (directory() below), so
  -- the scan plans it there alone and the estimate counts it once per
  -- endpoint, not once per segment.
  last_segment = true,
  -- bn-8ejx: the same list in every endpoint of a directory, so the scan
  -- plans it once per origin, session, request and directory.
  per_directory = true,

  run = function(ctx)
    local dir = directory(ctx)
    if dir == nil then return end

    -- The control: two names nobody serves. The site must answer them
    -- plainly for any later answer to mean something.
    local softs, control = {}, nil
    for _, name in ipairs(SOFT) do
      local p = ctx:send(ctx.point:with(name))
      if not usable(p) then return end
      control = control or p
      if p.status == 200 then softs[#softs + 1] = p end
    end
    local reports = 0

    for _, entry in ipairs(LIST) do
      local r = ctx:send(ctx.point:with(entry[1]))
      -- A refusal (the ceiling, scope, the pass) or a challenge ends the
      -- run; the same request is not made again.
      if r.refused or r.blocked then return end
      local kind = KINDS[entry[2]]
      local info = recognise(ctx, softs, kind, r)
      if info then
        local second = ctx:send(ctx.point:with(entry[1]))
        if second.refused or second.blocked then
          -- Cannot confirm: say so, at the lower confidence, and stop.
          report(ctx, entry, kind, info, r, nil, control, dir)
          return
        end
        -- A second answer that is not the file: one odd answer, no finding.
        if recognise(ctx, softs, kind, second) then
          info.confirmed = true
          report(ctx, entry, kind, info, r, second, control, dir)
          reports = reports + 1
          if reports >= MAX_REPORTS then return end
        end
      end
    end
  end,
}
