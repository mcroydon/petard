-- Stateful Lua edge worker backed by isolated per-app KV (in-memory or live bloodkey).
local raw = kv_get("hits")
local n = 0
if raw ~= nil then
    n = tonumber(raw)
end
n = n + 1
kv_set("hits", tostring(n))
print("worker=counter method=" .. req_method() .. " path=" .. req_path() .. " hits=" .. tostring(n))
