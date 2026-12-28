-- Shift log: the last 12 local notes, never served as a page or sent over the line.
local file = "handover.txt"

function on_start()
  bbs.print("handover: .handover [TEXT] reads the log or adds a local note")
end

function on_command(line)
  local cmd, text = line:match("^(%S+)%s*(.*)$")
  if cmd ~= ".handover" then return false end
  local data, why = bbs.read(file)
  if not data and why ~= "no such file" then
    bbs.print("handover: cannot read log: " .. why)
    return true
  end
  local notes = {}
  for note in (data or ""):gmatch("[^\r\n]+") do notes[#notes + 1] = note end
  if text == "" then
    if #notes == 0 then bbs.print("handover: no notes") end
    for _, note in ipairs(notes) do bbs.print("handover: " .. note) end
  elseif #text > 240 then
    bbs.print("handover: maximum 240 bytes per note")
  else
    notes[#notes + 1] = os.date("!%Y-%m-%d %H:%M UTC", bbs.now()) .. " | " .. text:gsub("%c", " ")
    while #notes > 12 do table.remove(notes, 1) end
    local ok, err = bbs.write(file, table.concat(notes, "\n") .. "\n")
    if ok then bbs.print("handover: note saved")
    else bbs.print("handover: note not saved: " .. err) end
  end
  return true
end
