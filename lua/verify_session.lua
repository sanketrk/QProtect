local cjson = require "cjson.safe"
local mounted_route_policy = require "route_killswitch_config"
local function setting(name, default)
    local value = os.getenv(name)
    if value == nil or value == "" then return default end
    return value
end

local chunk_size = 3000
local max_chunks = 4
local algorithm = setting("QPROTECT_SESSION_ALGORITHM", "ML-DSA-65")
local cookie_name = algorithm == "HS256" and "QPROTECT_SESSION_HS256" or "QPROTECT_SESSION_MLDSA65"

local function number_setting(name, default, minimum, maximum)
    local value = tonumber(setting(name, ""))
    if value == nil or value ~= value then return default end
    return math.floor(math.max(minimum, math.min(maximum, value)))
end

local function route_configured(name, method, uri)
    local configured = setting(name, "")
    local request_path = method .. " " .. uri
    for item in configured:gmatch("[^,]+") do
        local route = item:match("^%s*(.-)%s*$")
        local route_method, route_path = route:match("^(%S+)%s+(.+)$")
        if route_method == method and route_path then
            if route_path == uri then return true end
            if route_path:sub(-1) == "*" then
                local prefix = route_path:sub(1, -2)
                if #prefix > 0 and uri:sub(1, #prefix) == prefix then return true end
            end
        elseif route == request_path then
            return true
        end
    end
    return false
end

local function public_request()
    local uri = ngx.var.uri
    local method = ngx.req.get_method()
    -- This URI is only reachable through ngx.location.capture from this file;
    -- Nginx's `internal` directive rejects browser requests to it.
    if uri == "/_qprotect_jwks" and method == "GET" then return true end
    return route_configured("QPROTECT_SESSION_PUBLIC_ROUTES", method, uri)
end

local function enforce_route_kill_switch()
    -- JWKS is an internal subrequest made by QProtect itself, not an
    -- application route an operator can disable.
    if ngx.var.uri == "/_qprotect_jwks" then return true end

    local switches = ngx.shared.qprotect_route_killswitch
    if not switches then
        ngx.log(ngx.ERR, "route kill-switch dictionary is unavailable")
        ngx.status = ngx.HTTP_SERVICE_UNAVAILABLE
        ngx.header.content_type = "application/json"
        ngx.say('{"error":"route control unavailable"}')
        return ngx.exit(ngx.HTTP_SERVICE_UNAVAILABLE)
    end

    local path = ngx.var.uri or "/"
    local method = ngx.req.get_method()
    local mounted_disabled, policy_error = mounted_route_policy.is_disabled(method, path)
    if policy_error then
        ngx.log(ngx.ERR, "mounted route kill-switch policy unavailable: ", policy_error)
        ngx.status = ngx.HTTP_SERVICE_UNAVAILABLE
        ngx.header.content_type = "application/json"
        ngx.say('{"error":"route control unavailable"}')
        return ngx.exit(ngx.HTTP_SERVICE_UNAVAILABLE)
    end
    if mounted_disabled then
        ngx.log(ngx.WARN, "mounted route kill-switch active method=", method, " path=", path)
        ngx.status = ngx.HTTP_SERVICE_UNAVAILABLE
        ngx.header.content_type = "application/json"
        ngx.say('{"error":"route temporarily disabled"}')
        return ngx.exit(ngx.HTTP_SERVICE_UNAVAILABLE)
    end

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

    for _, candidate in ipairs(candidates) do
        if switches:get("route:" .. ngx.md5(method .. " " .. candidate))
            or switches:get("route:" .. ngx.md5("* " .. candidate)) then
            ngx.log(ngx.WARN, "route kill-switch active method=", method, " path=", path)
            ngx.status = ngx.HTTP_SERVICE_UNAVAILABLE
            ngx.header.content_type = "application/json"
            ngx.say('{"error":"route temporarily disabled"}')
            return ngx.exit(ngx.HTTP_SERVICE_UNAVAILABLE)
        end
    end
    return true
end

-- Client-supplied copies of these internal headers must never reach the
-- native verifier or the upstream service.
ngx.req.clear_header("X-QProtect-MLDSA-Public")
ngx.req.clear_header("X-QProtect-MLDSA-Token")
ngx.req.clear_header("X-QProtect-HS256-Token")
ngx.var.qprotect_session_decision = ""
ngx.var.qprotect_mldsa_result = ""
ngx.var.qprotect_session_algorithm = ""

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
    local log_window = number_setting("QPROTECT_SESSION_AUTH_LOG_WINDOW_SECONDS", 60, 1, 86400)
    if logs and logs:add("auth:" .. client_ip, true, log_window) then
        ngx.log(ngx.WARN, "session authorization rejected client=", client_ip,
            " reason=", reason or "invalid_session")
    end
    local accept = ngx.var.http_accept or ""
    local sign_in_uri = setting("QPROTECT_SESSION_SIGN_IN_URI", "")
    if sign_in_uri ~= "" and accept:find("text/html", 1, true) then
        return ngx.redirect(sign_in_uri, ngx.HTTP_MOVED_TEMPORARILY)
    end
    ngx.status = ngx.HTTP_UNAUTHORIZED
    ngx.header.content_type = "application/json"
    ngx.say('{"authenticated":false,"error":"invalid session"}')
    return ngx.exit(ngx.HTTP_UNAUTHORIZED)
end

local function apply_request_rate_limit(method, uri)
    if not route_configured("QPROTECT_SESSION_RATE_LIMIT_ROUTES", method, uri) then
        return true
    end
    local limits = ngx.shared.qprotect_request_limit
    if not limits then
        ngx.log(ngx.ERR, "request rate-limit dictionary is unavailable")
        ngx.status = ngx.HTTP_SERVICE_UNAVAILABLE
        return ngx.exit(ngx.HTTP_SERVICE_UNAVAILABLE)
    end
    local route_key = method .. " " .. uri
    local key = "route:" .. ngx.md5(route_key) .. ":" ..
        (ngx.var.binary_remote_addr or ngx.var.remote_addr or "unknown")
    local window = number_setting("QPROTECT_SESSION_RATE_LIMIT_WINDOW_SECONDS", 60, 1, 86400)
    local maximum = number_setting("QPROTECT_SESSION_RATE_LIMIT_MAX", 10, 1, 1000000)
    local count, err = limits:incr(key, 1, 0, window)
    if not count then
        ngx.log(ngx.ERR, "request rate-limit counter unavailable: ", err or "unknown")
        ngx.status = ngx.HTTP_SERVICE_UNAVAILABLE
        return ngx.exit(ngx.HTTP_SERVICE_UNAVAILABLE)
    end
    if count > maximum then
        ngx.header["Retry-After"] = tostring(window)
        ngx.status = 429
        ngx.header.content_type = "application/json"
        ngx.say('{"error":"request rate limit exceeded"}')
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
    local window = number_setting("QPROTECT_SESSION_VERIFY_FAILURE_WINDOW_SECONDS", 60, 1, 86400)
    local maximum = number_setting("QPROTECT_SESSION_VERIFY_FAILURE_LIMIT", 30, 1, 1000000)
    local key = "verify:" .. (ngx.var.binary_remote_addr or ngx.var.remote_addr)
    local failures = limits:get(key) or 0
    if failures >= maximum then
        local logs = ngx.shared.qprotect_auth_failure_logs
        local client_ip = ngx.var.remote_addr or "unknown"
        local log_window = number_setting("QPROTECT_SESSION_AUTH_LOG_WINDOW_SECONDS", 60, 1, 86400)
        if logs and logs:add("verify-limit:" .. client_ip, true, log_window) then
            ngx.log(ngx.WARN, "session verifier rate-limited client=", client_ip)
        end
        ngx.header["Retry-After"] = tostring(window)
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
    local ttl = number_setting("QPROTECT_SESSION_JWKS_CACHE_TTL_SECONDS", 300, 5, 3600)
    local stale_ttl = number_setting("QPROTECT_SESSION_JWKS_STALE_TTL_SECONDS", 900, 1, 86400)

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
        if not encoded or not cache:set("keys:stale", encoded, ttl + stale_ttl)
            or not cache:set("keys", encoded, ttl)
            or not cache:set("keys-fresh-until", ngx.time() + ttl, ttl + stale_ttl) then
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
    local inflight_ttl = number_setting("QPROTECT_SESSION_VERIFY_INFLIGHT_TTL_SECONDS", 60, 1, 3600)
    local concurrency_limit = number_setting("QPROTECT_SESSION_VERIFY_CONCURRENCY_LIMIT", 2, 1, 10000)
    local count, err = inflight:incr(client_key, 1, 0, inflight_ttl)
    if not count then
        ngx.log(ngx.ERR, "could not reserve native verifier slot: ", err or "unknown")
        return nil, "unavailable"
    end
    inflight:expire(client_key, inflight_ttl)
    if count > concurrency_limit then
        inflight:incr(client_key, -1)
        local logs = ngx.shared.qprotect_auth_failure_logs
        local client_ip = ngx.var.remote_addr or "unknown"
        local log_window = number_setting("QPROTECT_SESSION_AUTH_LOG_WINDOW_SECONDS", 60, 1, 86400)
        if logs and logs:add("verify-concurrency:" .. client_ip, true, log_window) then
            ngx.log(ngx.WARN, "session verifier concurrency limit reached client=", client_ip)
        end
        return nil, "limited"
    end
    ngx.ctx.qprotect_verify_slot = client_key
    ngx.req.set_header("X-QProtect-MLDSA-Public", encoded_public)
    ngx.req.set_header("X-QProtect-MLDSA-Token", token)
    ngx.var.qprotect_session_algorithm = "ML-DSA-65"
    ngx.var.qprotect_session_decision = "verified"
    return true
end

if enforce_route_kill_switch() ~= true then return end

local limited = apply_request_rate_limit(ngx.req.get_method(), ngx.var.uri)
if limited ~= true then return limited end

if public_request() then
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
local issuer = setting("QPROTECT_SESSION_ISSUER", "")
local audience = setting("QPROTECT_SESSION_AUDIENCE", "")
if issuer == "" or audience == "" then
    ngx.log(ngx.ERR, "session issuer or audience is not configured")
    ngx.status = ngx.HTTP_SERVICE_UNAVAILABLE
    ngx.say('{"error":"session verification unavailable"}')
    return ngx.exit(ngx.HTTP_SERVICE_UNAVAILABLE)
end
local max_token_age = number_setting("QPROTECT_SESSION_MAX_TOKEN_AGE_SECONDS", 900, 1, 86400)
local max_token_lifetime = number_setting("QPROTECT_SESSION_MAX_TOKEN_LIFETIME_SECONDS", 900, 1, 86400)
local clock_skew = number_setting("QPROTECT_SESSION_CLOCK_SKEW_SECONDS", 30, 0, 300)
if type(header) ~= "table" or header.alg ~= algorithm or header.typ ~= "JWT"
    or type(payload) ~= "table" or type(payload.sub) ~= "string"
    or payload.iss ~= issuer or payload.aud ~= audience
    or type(payload.iat) ~= "number" or type(payload.exp) ~= "number"
    or payload.iat > now + clock_skew or payload.iat < now - max_token_age
    or payload.exp <= now or payload.exp - payload.iat > max_token_lifetime
    or (payload.nbf ~= nil and (type(payload.nbf) ~= "number" or payload.nbf > now + clock_skew)) then
    return reject("invalid_claims")
end

if algorithm == "HS256" then
    if #signature ~= 32 then return reject("invalid_signature_length") end
    local expected_kid = setting("QPROTECT_SESSION_HS256_KID", "")
    if expected_kid == "" or header.kid ~= expected_kid then
        return reject("invalid_key_id")
    end
    if setting("QPROTECT_PKCS11_MODULE", "") == ""
        or setting("QPROTECT_PKCS11_TOKEN_LABEL", "") == ""
        or setting("QPROTECT_PKCS11_KEY_LABEL", "") == ""
        or setting("QPROTECT_PKCS11_PIN_FILE", "") == "" then
        ngx.log(ngx.ERR, "PKCS#11 session verifier is not configured")
        ngx.status = ngx.HTTP_SERVICE_UNAVAILABLE
        ngx.say('{"error":"session verification unavailable"}')
        return ngx.exit(ngx.HTTP_SERVICE_UNAVAILABLE)
    end
    local allowed = enforce_verify_failure_limit()
    if allowed ~= true then return allowed end
    local inflight = ngx.shared.qprotect_verify_inflight
    if not inflight then
        ngx.log(ngx.ERR, "verification in-flight dictionary is unavailable")
        ngx.status = ngx.HTTP_SERVICE_UNAVAILABLE
        return ngx.exit(ngx.HTTP_SERVICE_UNAVAILABLE)
    end
    local inflight_ttl = number_setting("QPROTECT_SESSION_VERIFY_INFLIGHT_TTL_SECONDS", 60, 1, 3600)
    local concurrency_limit = number_setting("QPROTECT_SESSION_VERIFY_CONCURRENCY_LIMIT", 2, 1, 10000)
    local client_key = "inflight:" .. (ngx.var.binary_remote_addr or ngx.var.remote_addr)
    local count, err = inflight:incr(client_key, 1, 0, inflight_ttl)
    if not count then
        ngx.log(ngx.ERR, "could not reserve HSM verification slot: ", err or "unknown")
        ngx.status = ngx.HTTP_SERVICE_UNAVAILABLE
        return ngx.exit(ngx.HTTP_SERVICE_UNAVAILABLE)
    end
    inflight:expire(client_key, inflight_ttl)
    if count > concurrency_limit then
        inflight:incr(client_key, -1)
        ngx.header["Retry-After"] = tostring(inflight_ttl)
        ngx.status = 429
        ngx.header.content_type = "application/json"
        ngx.say('{"error":"too many concurrent session verifications"}')
        return ngx.exit(429)
    end
    ngx.ctx.qprotect_verify_slot = client_key
    ngx.req.set_header("X-QProtect-HS256-Token", token)
    ngx.var.qprotect_session_algorithm = "HS256"
    ngx.var.qprotect_session_decision = "verified"
    ngx.ctx.qprotect_session_subject = payload.sub
    return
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
