-- runtime/schema.lua
local json = require("runtime.json")

local schema = {}

function schema.load(path)
  local content = love.filesystem.read(path)
  if not content then
    error("Cannot read " .. path)
  end

  local data, pos, err = json.decode(content, 1, nil)
  if err then
    error("Error JSON: " .. err)
  end

  return data
end

return schema
