local config = require "route_killswitch_config"
local ok, detail = config.load()
if ok then
    ngx.log(ngx.NOTICE, "mounted route kill-switch policy loaded entries=", detail)
else
    ngx.log(ngx.ERR, "mounted route kill-switch policy failed to load: ", detail)
end
