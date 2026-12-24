local slot_key = ngx.ctx.qprotect_verify_slot
if slot_key then
    local inflight = ngx.shared.qprotect_verify_inflight
    if inflight then
        inflight:incr(slot_key, -1)
    end
end

if ngx.var.qprotect_mldsa_result ~= "invalid" then return end
local limits = ngx.shared.qprotect_verify_failures
if not limits then
    ngx.log(ngx.ERR, "verification failure-limit dictionary is unavailable")
    return
end
local key = "verify:" .. (ngx.var.binary_remote_addr or ngx.var.remote_addr)
local count, err = limits:incr(key, 1, 0, 60)
if not count then
    ngx.log(ngx.ERR, "could not record invalid session signature: ", err or "unknown")
elseif count == 1 or count == 30 then
    ngx.log(ngx.WARN, "ML-DSA authentication failure from client ",
        ngx.var.remote_addr or "unknown", "; failures in 60s window=", count)
end
