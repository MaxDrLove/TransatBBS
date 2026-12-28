-- beacon.lua: an "alive" note at a fixed interval, and a status page made on demand
--
-- TransatBBS station script (docs/TRANSAT-SCRIPT.md). Start the station with
--   ./transat_bbs --node na --peer eu --serial /dev/ttyUSB0 --key-file secret.key --script scripts/beacon.lua
-- Every 15 minutes the station sends an "alive" note, "na QRV", to the
-- presence registry of the other station. When a station asks for the page
-- "status" (page get status), this script writes it at that moment; every
-- other page is the published file, as without a script.
--
-- Settings, optional: the file data_ID/script/beacon.txt, two lines:
--   the interval in seconds (60 or more; less only for tests, 1 at least)
--   the text sent after the name of the station
-- Without the file: 900 seconds and "QRV".

local interval, note = 900, "QRV"
local started = bbs.now()
local next_at = started + 5         -- the first note leaves a few seconds after the start
local sent, heard = 0, 0

-- The settings file is data: only a number and one line of text are taken from it.
local function settings()
  local text = bbs.read("beacon.txt")
  if not text then return end
  local seconds, words = text:match("^%s*(%d+)[^\n]*\n?([^\n]*)")
  seconds = tonumber(seconds)
  if seconds and seconds >= 1 and seconds <= 86400 then interval = math.floor(seconds) end
  words = words and words:gsub("%c", " "):sub(1, 60) or ""
  if words:find("%S") then note = words end
end

-- 3725 -> "1 h 02 min"
local function duration(seconds)
  local minutes = seconds // 60
  if minutes < 60 then return minutes .. " min" end
  return string.format("%d h %02d min", minutes // 60, minutes % 60)
end

function on_start()
  settings()
  bbs.print("beacon: \"" .. bbs.status().node .. " " .. note .. "\" every " .. interval .. " s; page status on demand")
end

function on_tick(now)
  if now < next_at then return end
  next_at = now + interval
  local seq, why = bbs.send("alive", bbs.status().node .. " " .. note)
  if seq then
    sent = sent + 1
  else
    bbs.print("beacon: note not sent: " .. tostring(why))
  end
end

function on_message(m)
  heard = heard + 1
end

function on_page_request(name, from)
  if name ~= "status" then return nil end       -- any other page: the published file
  local s = bbs.status()
  local line = s.line
  if line == "binary" then
    line = s.baud .. " baud"
  elseif line == "morse" then
    line = "Morse, " .. s.wpm .. " WPM"
  else
    line = "paper telegrams"
  end
  return table.concat({
    "# Station " .. s.node,
    os.date("!%Y-%m-%d %H:%M UTC", bbs.now()),
    "* Running for " .. duration(bbs.now() - started),
    "* Line: " .. line .. ", link " .. (s.link and "up" or "down"),
    "* Frames waiting: " .. s.spool,
    "* Notes sent: " .. sent .. ", every " .. interval .. " s",
    "* Messages received: " .. heard,
    "=> index Home page",
    "",
  }, "\n")
end
