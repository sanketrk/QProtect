local cjson = require "cjson"

ngx.header.content_type = "application/json"
ngx.say(cjson.encode({
    status = "ok",
    service = "QProtect",
    pqc_mode = os.getenv("QPROTECT_PQC_MODE") or "off"
}))
