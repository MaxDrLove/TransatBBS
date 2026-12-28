-- One local reminder per session. No traffic, even when the line is down.
local due, message

function on_start()
  bbs.print("remind: .remind SECONDS TEXT | .remind | .remind cancel")
end

function on_command(line)
  local cmd, rest = line:match("^(%S+)%s*(.*)$")
  if cmd ~= ".remind" then return false end
  if rest == "cancel" then
    due, message = nil, nil
    bbs.print("remind: cleared")
  elseif rest == "" then
    if due then bbs.print("remind: " .. math.max(0, due - bbs.now()) .. " s | " .. message)
    else bbs.print("remind: nothing scheduled") end
  else
    local seconds, text = rest:match("^(%d+)%s+(.+)$")
    seconds = tonumber(seconds)
    if not seconds or seconds < 1 or seconds > 86400 then
      bbs.print("usage: .remind SECONDS TEXT (1 to 86400)")
    else
      due, message = bbs.now() + seconds, text
      bbs.print("remind: set for " .. seconds .. " s")
    end
  end
  return true
end

function on_tick(now)
  if due and now >= due then
    bbs.print("REMINDER: " .. message)
    due, message = nil, nil
  end
end
