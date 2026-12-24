local cjson = require "cjson.safe"
local chunk_size = 3000
local max_chunks = 4
local algorithm = "ML-DSA-65"
local cookie_name = "QPROTECT_SESSION_MLDSA65"
local issuer = "qprotect-login-app"
local audience = "qprotect-session-proxy"
local jwks_stale_ttl = 900

-- Only the sign-in UI and session issuance/clearing routes are public.
local function public_request()
    local uri = ngx.var.uri
    local method = ngx.req.get_method()
    if (uri == "/" or uri == "/index.html" or uri == "/login.js")
        and (method == "GET" or method == "HEAD") then
        return true
    end
    -- This URI is only reachable through ngx.location.capture from this file;
    -- Nginx's `internal` directive rejects browser requests to it.
    if uri == "/_qprotect_jwks" and method == "GET" then return true end
    return (uri == "/api/login" or uri == "/api/logout") and method == "POST"
end

-- Client-supplied copies of these internal headers must never reach the
-- native verifier or the upstream service.
ngx.req.clear_header("X-QProtect-MLDSA-Public")
ngx.req.clear_header("X-QProtect-MLDSA-Token")
ngx.var.qprotect_session_decision = ""
ngx.var.qprotect_mldsa_result = ""

local function b64url_decode(value)
    if type(value) ~= "string" or not value:match("^[A-Za-z0-9_-]*$") then
        return nil
    end
    local standard = value:gsub("-", "+"):gsub("_", "/")
    local remainder = #standard % 4
    if remainder == 1 then return nil end
    if remainder > 0 then standard = standard .. string.rep("=", 4 - remainder) end
    return ngx.decode_base64(standard)
end

local function reject(reason)
    local logs = ngx.shared.qprotect_auth_failure_logs
    local client_ip = ngx.var.remote_addr or "unknown"
    if logs and logs:add("auth:" .. client_ip, true, 60) then
        ngx.log(ngx.WARN, "session authorization rejected client=", client_ip,
            " reason=", reason or "invalid_session")
    end
    local accept = ngx.var.http_accept or ""
    if accept:find("text/html", 1, true) then
        return ngx.redirect("/index.html", ngx.HTTP_MOVED_TEMPORARILY)
    end
    ngx.status = ngx.HTTP_UNAUTHORIZED
    ngx.header.content_type = "application/json"
    ngx.say('{"authenticated":false,"error":"invalid session"}')
    return ngx.exit(ngx.HTTP_UNAUTHORIZED)
end

local function rate_limit_login()
    local limits = ngx.shared.qprotect_login_limit
    if not limits then
        ngx.log(ngx.ERR, "login rate-limit dictionary is unavailable")
        ngx.status = ngx.HTTP_SERVICE_UNAVAILABLE
        return ngx.exit(ngx.HTTP_SERVICE_UNAVAILABLE)
    end
    local key = "login:" .. (ngx.var.binary_remote_addr or ngx.var.remote_addr)
    local count, err = limits:incr(key, 1, 0, 60)
    if not count then
        ngx.log(ngx.ERR, "login rate-limit counter unavailable: ", err or "unknown")
        ngx.status = ngx.HTTP_SERVICE_UNAVAILABLE
        return ngx.exit(ngx.HTTP_SERVICE_UNAVAILABLE)
    end
    if count > 10 then
        ngx.header["Retry-After"] = "60"
        ngx.status = 429
        ngx.header.content_type = "application/json"
        ngx.say('{"error":"too many login attempts"}')
        return ngx.exit(429)
    end
    return true
end

local function enforce_verify_failure_limit()
    local limits = ngx.shared.qprotect_verify_failures
    if not limits then
        ngx.log(ngx.ERR, "verification failure-limit dictionary is unavailable")
        ngx.status = ngx.HTTP_SERVICE_UNAVAILABLE
        return ngx.exit(ngx.HTTP_SERVICE_UNAVAILABLE)
    end
    local key = "verify:" .. (ngx.var.binary_remote_addr or ngx.var.remote_addr)
    local failures = limits:get(key) or 0
    if failures >= 30 then
        local logs = ngx.shared.qprotect_auth_failure_logs
        local client_ip = ngx.var.remote_addr or "unknown"
        if logs and logs:add("verify-limit:" .. client_ip, true, 60) then
            ngx.log(ngx.WARN, "session verifier rate-limited client=", client_ip)
        end
        ngx.header["Retry-After"] = "60"
        ngx.header.content_type = "application/json"
        ngx.say('{"error":"too many invalid session signatures"}')
        return ngx.exit(429)
    end
    return true
end

local function read_session_cookie()
    local raw = ngx.var.http_cookie
    if not raw or raw == "" then return nil, false end
    local legacy
    local chunks = {}
    local saw_session_cookie = false
    for pair in raw:gmatch("[^;]+") do
        local name, value = pair:match("^%s*([^=]+)=([^;]*)%s*$")
        if name then
            if name == cookie_name then
                if legacy ~= nil then return nil, true end
                legacy = value
                saw_session_cookie = true
            else
                local suffix = name:match("^" .. cookie_name .. "_(.+)$")
                if suffix then
                    saw_session_cookie = true
                    if not suffix:match("^[0-9]$") then return nil, true end
                    local index = tonumber(suffix)
                    if index >= max_chunks or chunks[index] ~= nil or #value > chunk_size then
                        return nil, true
                    end
                    chunks[index] = value
                end
            end
        end
    end
    if legacy ~= nil then
        if next(chunks) ~= nil then return nil, true end
        return legacy, true
    end
    if not saw_session_cookie then return nil, false end
    local count = 0
    for _ in pairs(chunks) do count = count + 1 end
    if count == 0 or count > max_chunks then return nil, true end
    local token = {}
    for index = 0, count - 1 do
        if chunks[index] == nil then return nil, true end
        token[#token + 1] = chunks[index]
    end
    return table.concat(token), true
end

local function verify_mldsa65(signature, kid, token)
    if type(kid) ~= "string" or #kid == 0 or #kid > 128 or #signature ~= 3309 then return false end
    local cache = ngx.shared.qprotect_jwks
    if not cache then return nil, "unavailable" end
    local ttl = tonumber(os.getenv("QPROTECT_SESSION_JWKS_CACHE_TTL_SECONDS")) or 300
    ttl = math.max(5, math.min(ttl, 3600))

    local function fetch_jwks()
        local res = ngx.location.capture("/_qprotect_jwks")
        if not res or res.status ~= ngx.HTTP_OK or type(res.body) ~= "string" or #res.body > 65536 then
            ngx.log(ngx.ERR, "session JWKS subrequest failed; status=", res and res.status or "none",
                " body_length=", res and res.body and #res.body or 0)
            return nil
        end
        local document = cjson.decode(res.body)
        if type(document) ~= "table" or type(document.keys) ~= "table" then
            ngx.log(ngx.ERR, "session JWKS response is not a key set")
            return nil
        end
        local valid = {}
        for _, jwk in ipairs(document.keys) do
            if type(jwk) == "table" and jwk.kty == "AKP" and jwk.alg == "ML-DSA-65"
                and type(jwk.kid) == "string" and #jwk.kid > 0 and #jwk.kid <= 128
                and type(jwk.pub) == "string" and jwk.priv == nil
                and (jwk.use == nil or jwk.use == "sig") then
                local can_verify = true
                if jwk.key_ops ~= nil then
                    can_verify = false
                    if type(jwk.key_ops) == "table" then
                        for _, op in ipairs(jwk.key_ops) do if op == "verify" then can_verify = true end end
                    end
                end
                local raw = can_verify and b64url_decode(jwk.pub) or nil
                if raw and #raw == 1952 then valid[jwk.kid] = jwk.pub end
            end
        end
        if next(valid) == nil then
            ngx.log(ngx.ERR, "session JWKS has no usable ML-DSA-65 verification keys")
            return nil
        end
        local encoded = cjson.encode(valid)
        if not encoded or not cache:set("keys:stale", encoded, ttl + jwks_stale_ttl)
            or not cache:set("keys", encoded, ttl)
            or not cache:set("keys-fresh-until", ngx.time() + ttl, ttl + jwks_stale_ttl) then
            ngx.log(ngx.ERR, "could not cache session JWKS")
            return nil
        end
        return valid
    end

    local encoded = cache:get("keys")
    local fresh_until = cache:get("keys-fresh-until") or 0
    local keys = fresh_until > ngx.time() and encoded and cjson.decode(encoded) or nil
    if type(keys) ~= "table" or next(keys) == nil then
        if cache:add("initial-fetch-lock", true, 5) then
            keys = fetch_jwks()
            cache:delete("initial-fetch-lock")
        else
            -- Coalesce concurrent cold-cache requests into one JWKS fetch.
            for _ = 1, 50 do
                ngx.sleep(0.01)
                encoded = cache:get("keys")
                fresh_until = cache:get("keys-fresh-until") or 0
                keys = fresh_until > ngx.time() and encoded and cjson.decode(encoded) or nil
                if type(keys) == "table" and next(keys) ~= nil then break end
            end
        end
    end
    if type(keys) ~= "table" or next(keys) == nil then
        encoded = cache:get("keys:stale")
        keys = encoded and cjson.decode(encoded) or nil
        if type(keys) == "table" and next(keys) ~= nil then
            ngx.log(ngx.WARN, "using stale session JWKS after refresh failure")
        end
    end
    if not keys then
        ngx.log(ngx.ERR, "could not retrieve a valid session JWKS")
        return nil, "unavailable"
    end
    -- An unknown kid is rejected without a network refresh. Normal cache
    -- expiry handles rotation, so attacker-chosen IDs cannot trigger JWKS I/O.
    local encoded_public = keys[kid]
    if not encoded_public then return false end
    local inflight = ngx.shared.qprotect_verify_inflight
    if not inflight then return nil, "unavailable" end
    local client_key = "inflight:" .. (ngx.var.binary_remote_addr or ngx.var.remote_addr)
    local count, err = inflight:incr(client_key, 1, 0, 60)
    if not count then
        ngx.log(ngx.ERR, "could not reserve native verifier slot: ", err or "unknown")
        return nil, "unavailable"
    end
    inflight:expire(client_key, 60)
    if count > 2 then
        inflight:incr(client_key, -1)
        local logs = ngx.shared.qprotect_auth_failure_logs
        local client_ip = ngx.var.remote_addr or "unknown"
        if logs and logs:add("verify-concurrency:" .. client_ip, true, 60) then
            ngx.log(ngx.WARN, "session verifier concurrency limit reached client=", client_ip)
        end
        return nil, "limited"
    end
    ngx.ctx.qprotect_verify_slot = client_key
    ngx.req.set_header("X-QProtect-MLDSA-Public", encoded_public)
    ngx.req.set_header("X-QProtect-MLDSA-Token", token)
    ngx.var.qprotect_session_decision = "verified"
    return true
end

if public_request() then
    if ngx.var.uri == "/api/login" and ngx.req.get_method() == "POST" then
        local limited = rate_limit_login()
        if limited ~= true then return limited end
    end
    ngx.var.qprotect_session_decision = "public"
    return
end

local token, has_session_cookie = read_session_cookie()
if not has_session_cookie then return reject("missing_session") end
if not token or #token > chunk_size * max_chunks then return reject("malformed_session") end

local first_dot = token:find(".", 1, true)
local second_dot = first_dot and token:find(".", first_dot + 1, true)
if not first_dot or not second_dot or token:find(".", second_dot + 1, true) then
    return reject("malformed_jws")
end

local encoded_header = token:sub(1, first_dot - 1)
local encoded_payload = token:sub(first_dot + 1, second_dot - 1)
local encoded_signature = token:sub(second_dot + 1)
local header_json = b64url_decode(encoded_header)
local payload_json = b64url_decode(encoded_payload)
local signature = b64url_decode(encoded_signature)
if not header_json or not payload_json or not signature then return reject("malformed_jws") end

local header = cjson.decode(header_json)
local payload = cjson.decode(payload_json)
local now = ngx.time()
if type(header) ~= "table" or header.alg ~= algorithm or header.typ ~= "JWT"
    or type(payload) ~= "table" or type(payload.sub) ~= "string"
    or payload.iss ~= issuer or payload.aud ~= audience
    or type(payload.iat) ~= "number" or type(payload.exp) ~= "number"
    or payload.iat > now + 30 or payload.iat < now - 900
    or payload.exp <= now or payload.exp - payload.iat > 900
    or (payload.nbf ~= nil and (type(payload.nbf) ~= "number" or payload.nbf > now + 30)) then
    return reject("invalid_claims")
end

local allowed = enforce_verify_failure_limit()
if allowed ~= true then return allowed end
local verified, status = verify_mldsa65(signature, header.kid, token)
if status == "unavailable" then
    ngx.status = ngx.HTTP_SERVICE_UNAVAILABLE
    ngx.say('{"error":"session verification unavailable"}')
    return ngx.exit(ngx.HTTP_SERVICE_UNAVAILABLE)
end
if status == "limited" then
    ngx.header["Retry-After"] = "1"
    ngx.header.content_type = "application/json"
    ngx.say('{"error":"too many concurrent session verifications"}')
    return ngx.exit(429)
end
if not verified then return reject("unknown_or_invalid_key") end

ngx.ctx.qprotect_session_subject = payload.sub
