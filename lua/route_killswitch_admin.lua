local cjson = require "cjson.safe"
local switches = ngx.shared.qprotect_route_killswitch
local mounted_policy = require "route_killswitch_config"

local function respond(status, payload)
    ngx.status = status
    ngx.header.content_type = "application/json"
    ngx.say(cjson.encode(payload) or '{"error":"response encoding failed"}')
    return ngx.exit(status)
end

local function respond_routes(mounted, runtime)
    local mounted_json = #mounted == 0 and "[]" or cjson.encode(mounted)
    local runtime_json = #runtime == 0 and "[]" or cjson.encode(runtime)
    ngx.status = ngx.HTTP_OK
    ngx.header.content_type = "application/json"
    ngx.say('{"mounted_routes":' .. mounted_json .. ',"runtime_routes":' .. runtime_json .. '}')
    return ngx.exit(ngx.HTTP_OK)
end

if not switches then
    ngx.log(ngx.ERR, "route kill-switch dictionary is unavailable")
    return respond(ngx.HTTP_SERVICE_UNAVAILABLE, { error = "route control unavailable" })
end

local uri = ngx.var.uri
local method = ngx.req.get_method()
if uri == "/_qprotect/admin/routes" and method == "GET" then
    local configured, policy_error = mounted_policy.list()
    if not configured then
        ngx.log(ngx.ERR, "mounted route kill-switch policy unavailable: ", policy_error)
        return respond(ngx.HTTP_SERVICE_UNAVAILABLE, { error = "route control unavailable" })
    end
    local active = {}
    for _, key in ipairs(switches:get_keys(256)) do
        if key:sub(1, 6) == "route:" then
            local entry = cjson.decode(switches:get(key) or "")
            if type(entry) == "table" then active[#active + 1] = entry end
        end
    end
    return respond_routes(configured, active)
end

local operation
if uri == "/_qprotect/admin/routes/disable" and method == "POST" then
    operation = "disable"
elseif uri == "/_qprotect/admin/routes/enable" and method == "POST" then
    operation = "enable"
else
    ngx.header.allow = "GET, POST"
    return respond(ngx.HTTP_NOT_FOUND, { error = "not found" })
end

ngx.req.read_body()
local body = ngx.req.get_body_data()
if type(body) ~= "string" or #body == 0 or #body > 4096 then
    return respond(ngx.HTTP_BAD_REQUEST, { error = "request body must be JSON under 4 KiB" })
end

local request = cjson.decode(body)
if type(request) ~= "table" then
    return respond(ngx.HTTP_BAD_REQUEST, { error = "invalid JSON object" })
end

local route_method = request.method
local path = request.path
local wildcard_position = type(path) == "string" and path:find("*", 1, true) or nil
local valid_wildcard = wildcard_position == nil
    or (path:sub(-2) == "/*" and wildcard_position == #path)
if type(route_method) ~= "string" or #route_method > 16
    or (route_method ~= "*" and not route_method:match("^[A-Z]+$"))
    or type(path) ~= "string" or #path == 0 or #path > 1024
    or path:sub(1, 1) ~= "/" or path:find("[?#%z\1-\31\127]") or not valid_wildcard then
    return respond(ngx.HTTP_BAD_REQUEST, { error = "method or path is invalid" })
end

local route = route_method .. " " .. path
local key = "route:" .. ngx.md5(route)
if operation == "disable" then
    local ok, err = switches:set(key, cjson.encode({ method = route_method, path = path }))
    if not ok then
        ngx.log(ngx.ERR, "cannot store route kill-switch: ", err or "unknown error")
        return respond(507, { error = "route control storage full" })
    end
    return respond(ngx.HTTP_OK, { status = "disabled", method = route_method, path = path })
end

switches:delete(key)
return respond(ngx.HTTP_OK, { status = "enabled", method = route_method, path = path })
