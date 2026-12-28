-- TransatBBS station script (docs/TRANSAT-SCRIPT.md). Start the station with
--   ./transat_bbs --node na --peer eu --serial /dev/ttyUSB0 --key-file secret.key --script scripts/autoreply.lua
-- Each mail gets one short answer while nobody is at the station. A sender is
-- answered at most once per hour, so that two unattended stations do not keep
-- answering each other (the station also refuses more than 30 messages per
-- minute from a script). Change the text of the answer below to suit the
-- station. The text of a mail is data: it is looked at, never run.

-- autoreply.lua: answer every mail once per sender and per hour
local last = {}

function on_message(m)
  if m.type ~= "mail" then return end
  local who = m.from or "peer"
  if last[who] and bbs.now() - last[who] < 3600 then return end
  last[who] = bbs.now()
  bbs.send("mail", "Station unattended until 06:00 UTC. Your mail is kept.", m.from)
end
