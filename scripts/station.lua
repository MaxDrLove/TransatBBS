-- Public information desk. Only the local operator can change the notice.
function on_start()
  bbs.print("station: .setmotd TEXT publishes motd; botinfo is generated on request")
end

function on_command(line)
  local cmd, text = line:match("^(%S+)%s*(.*)$")
  if cmd ~= ".setmotd" then return false end
  if text == "" then
    bbs.print("usage: .setmotd TEXT")
    return true
  end
  local ok, why = bbs.page_publish("motd", "# Message of the day\n* " .. text .. "\n")
  if ok then bbs.print("station: motd published")
  else bbs.print("station: motd not published: " .. why) end
  return true
end

function on_page_request(name)
  if name ~= "botinfo" then return nil end
  local s = bbs.status()
  local line = s.line
  if line == "binary" then line = s.baud .. " baud"
  elseif line == "morse" then line = "Morse " .. s.wpm .. " WPM" end
  return "# Station " .. s.node .. "\nTransatBBS " .. s.version .. " | " .. line ..
         "\n" .. os.date("!%Y-%m-%d %H:%M UTC", bbs.now()) .. "\n"
end
