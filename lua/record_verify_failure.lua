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
end
