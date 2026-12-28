-- Informal session poll. One vote per reported station, not a verified identity.
local question, open, votes, count

local function results()
  if not question then return "no poll" end
  local yes, no = 0, 0
  for _, vote in pairs(votes) do
    if vote == "yes" then yes = yes + 1 else no = no + 1 end
  end
  return (open and "open" or "closed") .. " | yes " .. yes .. " | no " .. no .. " | " .. question
end

function on_start()
  bbs.print("poll: .poll open QUESTION | .poll | .poll close; remote: chat !vote yes or no")
end

function on_command(line)
  local cmd, rest = line:match("^(%S+)%s*(.*)$")
  if cmd ~= ".poll" then return false end
  local text = rest:match("^open%s+(.+)$")
  if text and #text <= 160 and utf8.len(text) then
    if open then bbs.print("poll: close the current poll first"); return true end
    question, open, votes, count = text:gsub("%c", " "), true, {}, 0
  elseif rest == "close" and open then
    open = false
  elseif rest ~= "" then
    bbs.print("usage: .poll open QUESTION (160 UTF-8 bytes max) | .poll | .poll close")
    return true
  end
  bbs.print("poll: " .. results())
  return true
end

function on_message(m)
  if not open or m.type ~= "chat" or m.to == "*" then return end
  local vote = m.text:match("^!vote (%a+)$")
  if vote ~= "yes" and vote ~= "no" then return end
  local id = m.from or bbs.status().peer or "?"
  if not votes[id] then
    if count == 64 then bbs.print("poll: 64 stations already recorded"); return end
    count = count + 1
  end
  votes[id] = vote
  bbs.print("poll: " .. results())
end

function on_page_request(name)
  if name ~= "poll" then return nil end
  return "# Station poll\n* " .. results() .. "\n" ..
         (open and "Send chat !vote yes or chat !vote no to this station.\n" or "")
end
