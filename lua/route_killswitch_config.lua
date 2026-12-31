local cjson = require "cjson.safe"

local M = {}
local rules = {}
local load_error
local loaded = false

local function valid_route(method, path)
    if type(method) ~= "string" or #method > 16
        or (method ~= "*" and not method:match("^[A-Z]+$"))
        or type(path) ~= "string" or #path == 0 or #path > 1024
        or path:sub(1, 1) ~= "/" or path:find("[?#%z\1-\31\127]") then
        return false
    end

    local wildcard_position = path:find("*", 1, true)
    return wildcard_position == nil
        or (path:sub(-2) == "/*" and wildcard_position == #path)
end

local function path_candidates(path)
    local candidates = { path }
    local base = path:gsub("/+$", "")
    if base == "" then base = "/" end
    if base == "/" then
        candidates[#candidates + 1] = "/*"
    else
        candidates[#candidates + 1] = base .. "/*"
        candidates[#candidates + 1] = "/*"
    end

    local position = 2
    while true do
        local slash = base:find("/", position, true)
        if not slash then break end
        local prefix = base:sub(1, slash - 1)
        if prefix ~= "" then candidates[#candidates + 1] = prefix .. "/*" end
        position = slash + 1
    end
    return candidates
end

function M.load()
    rules = {}
    load_error = nil
    loaded = true

    local path = os.getenv("QPROTECT_ROUTE_KILLSWITCH_FILE")
    if path == nil or path == "" then return true, 0 end

    local file, open_error = io.open(path, "rb")
    if not file then
        load_error = "cannot read mounted route policy: " .. tostring(open_error)
        return false, load_error
    end
    local document = file:read(65537)
    file:close()
    if type(document) ~= "string" or #document == 0 or #document > 65536 then
        load_error = "mounted route policy must be between 1 byte and 64 KiB"
        return false, load_error
    end

    local decoded, decode_error = cjson.decode(document)
    if type(decoded) ~= "table" or type(decoded.disabled_routes) ~= "table" then
        load_error = "mounted route policy must contain a disabled_routes array: "
            .. tostring(decode_error or "invalid structure")
        return false, load_error
    end

    local entries = decoded.disabled_routes
    local entry_count = #entries
    local key_count = 0
    for key in pairs(entries) do
        if type(key) ~= "number" or key < 1 or key > entry_count or key % 1 ~= 0 then
            load_error = "disabled_routes must be a JSON array"
            return false, load_error
        end
        key_count = key_count + 1
    end
    if key_count ~= entry_count or entry_count > 256 then
        load_error = "disabled_routes must contain at most 256 entries"
        return false, load_error
    end

    local next_rules = {}
    for index, route in ipairs(entries) do
        if type(route) ~= "table" or not valid_route(route.method, route.path) then
            load_error = "disabled_routes entry " .. tostring(index) .. " has an invalid method or path"
            return false, load_error
        end
        next_rules[route.method .. " " .. route.path] = true
    end

    rules = next_rules
    return true, entry_count
end

function M.is_disabled(method, path)
    if not loaded then return true, "route policy was not loaded by the worker" end
    if load_error then return true, load_error end

    for _, candidate in ipairs(path_candidates(path)) do
        if rules[method .. " " .. candidate] or rules["* " .. candidate] then
            return true
        end
    end
    return false
end

function M.list()
    if not loaded then return nil, "route policy was not loaded by the worker" end
    if load_error then return nil, load_error end

    local configured = {}
    for route in pairs(rules) do
        local method, path = route:match("^(%S+) (.+)$")
        configured[#configured + 1] = { method = method, path = path }
    end
    table.sort(configured, function(left, right)
        if left.method == right.method then return left.path < right.path end
        return left.method < right.method
    end)
    return configured
end

return M
