-- board.lua: a small message board driven by chat commands
--
-- TransatBBS station script (docs/TRANSAT-SCRIPT.md). Start the station with
--   ./transat_bbs --node na --peer eu --serial /dev/ttyUSB0 --key-file secret.key --script scripts/board.lua
-- Another station then types chat lines that start with "!":
--   chat !help          what the board understands
--   chat !post TEXT     adds a post (at most 200 bytes are kept)
--   chat !list          the last posts, one line each
--   chat !read N        post number N in full
-- and the board answers with a chat line. The whole board is also the light
-- page "board" (page get board). At this station, the console line "board"
-- shows the posts.
--
-- The last 50 posts are kept in data_ID/script/board.txt, one per line:
--   number|time|station|text
-- What comes from the line is data: it is cut, cleaned of control characters
-- and stored; it is never run, and it cannot add a line to the file or to the page.

local KEEP, TEXT_MAX, FILE = 50, 200, "board.txt"
local posts = {}                    -- { n = number, time = Unix time, from = station, text = ... }, oldest first
local next_n = 1

local function clean(text, max)
  text = text:gsub("%c", " "):gsub("^%s+", ""):gsub("%s+$", "")
  return text:sub(1, max)
end

local function load_posts()
  local data = bbs.read(FILE)
  if not data then return end
  for line in data:gmatch("[^\n]+") do
    local n, time, from, text = line:match("^(%d+)|(%d+)|([%w_-]*)|(.*)$")
    n, time = math.tointeger(tonumber(n)), math.tointeger(tonumber(time))
    if n and time and #posts < KEEP then
      posts[#posts + 1] = { n = n, time = time, from = from, text = clean(text, TEXT_MAX) }
      if n >= next_n then next_n = n + 1 end
    end
  end
end

local function save_posts()
  local lines = {}
  for i, p in ipairs(posts) do
    lines[i] = p.n .. "|" .. p.time .. "|" .. p.from .. "|" .. p.text
  end
  local ok, why = bbs.write(FILE, table.concat(lines, "\n") .. "\n")
  if not ok then bbs.print("board: " .. FILE .. " not written: " .. tostring(why)) end
end

local function stamp(time)
  return os.date("!%m-%d %H:%M", time)
end

local function one_line(p, max)
  local text = p.text
  if #text > max then text = text:sub(1, max - 3) .. "..." end
  return p.n .. " " .. p.from .. " " .. stamp(p.time) .. ": " .. text
end

local function post(from, text)
  text = clean(text, TEXT_MAX)
  if text == "" then return "board: nothing to post. Usage: !post TEXT" end
  posts[#posts + 1] = { n = next_n, time = bbs.now(), from = from, text = text }
  next_n = next_n + 1
  while #posts > KEEP do table.remove(posts, 1) end
  save_posts()
  return "board: post " .. (next_n - 1) .. " stored"
end

local function list()
  if #posts == 0 then return "board: no post yet. Add one with !post TEXT" end
  local lines = {}
  for i = #posts, math.max(1, #posts - 4), -1 do
    lines[#lines + 1] = one_line(posts[i], 60)
  end
  return "board: " .. table.concat(lines, " | ")
end

local function read(arg)
  local n = math.tointeger(tonumber(arg:match("^%d+")))
  if not n then return "board: usage: !read N (the number shown by !list)" end
  for _, p in ipairs(posts) do
    if p.n == n then return "board: " .. one_line(p, TEXT_MAX) end
  end
  return "board: no post " .. n
end

-- The answer to one chat line, or nil when the line is not for the board
local function answer(text, from)
  local word, rest = text:match("^!(%a+)%s*(.*)$")
  if not word then return nil end
  word = word:lower()
  if word == "help" then return "board: !list | !read N | !post TEXT | page: board" end
  if word == "post" then return post(from, rest) end
  if word == "list" then return list() end
  if word == "read" then return read(rest) end
  return "board: unknown command. Try !help"
end

function on_start()
  load_posts()
  bbs.print("board: " .. #posts .. " post(s); chat !help, page board, console: board")
end

function on_message(m)
  if m.type ~= "chat" then return end
  local reply = answer(m.text, m.from or bbs.status().peer or "peer")
  if not reply then return end
  local seq, why = bbs.send("chat", reply, m.from)
  if not seq then bbs.print("board: answer not sent: " .. tostring(why)) end
end

function on_page_request(name, from)
  if name ~= "board" then return nil end        -- any other page: the published file
  local lines = { "# Board of " .. bbs.status().node,
                  #posts .. " post(s), the newest first. To add one, send the chat line: !post TEXT" }
  local size = #lines[1] + #lines[2] + 2
  for i = #posts, 1, -1 do
    local line = "* " .. one_line(posts[i], TEXT_MAX)
    if size + #line + 1 > 4000 then break end   -- a page holds 4096 bytes
    lines[#lines + 1] = line
    size = size + #line + 1
  end
  return table.concat(lines, "\n") .. "\n"
end

function on_command(line)
  if line ~= "board" then return false end
  if #posts == 0 then bbs.print("board: no post yet") end
  for _, p in ipairs(posts) do bbs.print("board: " .. one_line(p, TEXT_MAX)) end
  return true
end
