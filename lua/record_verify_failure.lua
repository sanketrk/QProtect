local slot_key = ngx.ctx.qprotect_verify_slot
if slot_key then
    local inflight = ngx.shared.qprotect_verify_inflight
    if inflight then
        inflight:incr(slot_key, -1)
    end
end

local function number_setting(name, default, minimum, maximum)
    local value = tonumber(os.getenv(name) or "")
    if value == nil or value ~= value then return default end
    return math.floor(math.max(minimum, math.min(maximum, value)))
end

if ngx.var.qprotect_mldsa_result ~= "invalid" then return end
local limits = ngx.shared.qprotect_verify_failures
if not limits then
    ngx.log(ngx.ERR, "verification failure-limit dictionary is unavailable")
    return
end
local key = "verify:" .. (ngx.var.binary_remote_addr or ngx.var.remote_addr)
local window = number_setting("QPROTECT_SESSION_VERIFY_FAILURE_WINDOW_SECONDS", 60, 1, 86400)
local maximum = number_setting("QPROTECT_SESSION_VERIFY_FAILURE_LIMIT", 30, 1, 1000000)
local count, err = limits:incr(key, 1, 0, window)
if not count then
    ngx.log(ngx.ERR, "could not record invalid session signature: ", err or "unknown")
elseif count == 1 or count == maximum then
    ngx.log(ngx.WARN, "ML-DSA authentication failure from client ",
        ngx.var.remote_addr or "unknown", "; failures in window_seconds=", window,
        " count=", count)
end
