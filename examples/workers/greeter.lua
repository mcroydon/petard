-- Second isolated Lua worker proving per-app KV namespace isolation (cannot read counter's "hits").
local leaked = kv_get("hits")
local leak_str = "isolated"
if leaked ~= nil then
    leak_str = "LEAK:" .. leaked
end
local who = req_body()
if #who == 0 then
    who = "world"
end
print("worker=greeter hello=" .. who .. " path=" .. req_path() .. " kv_check=" .. leak_str)
