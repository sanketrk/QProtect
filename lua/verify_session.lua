local cjson = require "cjson.safe"
local chunk_size = 3000
local max_chunks = 4
local algorithm = os.getenv("QPROTECT_SESSION_JWS_ALGORITHM") or "HS256"
local cookie_name = algorithm == "ML-DSA-87" and "QPROTECT_SESSION_MLDSA87" or "QPROTECT_SESSION_HS256"
local legacy_cookie_name = "QPROTECT_SESSION"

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

local function reject()
    ngx.status = ngx.HTTP_UNAUTHORIZED
    ngx.header.content_type = "application/json"
    ngx.say('{"authenticated":false,"error":"invalid session"}')
    return ngx.exit(ngx.HTTP_UNAUTHORIZED)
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
            elseif name == legacy_cookie_name and algorithm == "HS256" then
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

local function verify_remote(jws)
    local response = ngx.location.capture("/_qprotect_session_verify", {
        method = ngx.HTTP_POST,
        body = cjson.encode({ jws = jws }),
    })
    if not response or response.status ~= ngx.HTTP_OK or type(response.body) ~= "string" then
        ngx.log(ngx.ERR, "session verification service failed; status=", response and response.status or "none")
        return nil, "unavailable"
    end
    local result = cjson.decode(response.body)
    if type(result) ~= "table" or type(result.valid) ~= "boolean" then return nil, "unavailable" end
    return result.valid
end

local function verify_mldsa87(signing_input, signature, kid, token)
    if type(kid) ~= "string" or #kid == 0 or #kid > 128 or #signature ~= 4627 then return false end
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
            if type(jwk) == "table" and jwk.kty == "AKP" and jwk.alg == "ML-DSA-87"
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
                if raw and #raw == 2592 then valid[jwk.kid] = jwk.pub end
            end
        end
        local encoded = cjson.encode(valid)
        if not encoded or not cache:set("keys", encoded, ttl) then
            ngx.log(ngx.ERR, "could not cache session JWKS")
            return nil
        end
        return valid
    end

    local encoded = cache:get("keys")
    local keys = encoded and cjson.decode(encoded) or nil
    if type(keys) ~= "table" then keys = fetch_jwks() end
    if not keys then
        ngx.log(ngx.ERR, "could not retrieve a valid session JWKS")
        return nil, "unavailable"
    end
    if keys[kid] == nil then
        -- Unknown key IDs can indicate rotation. Throttle refreshes across workers.
        if cache:add("refresh-lock", true, 5) then
            keys = fetch_jwks()
            if not keys then return nil, "unavailable" end
        else
            ngx.sleep(0.01)
            encoded = cache:get("keys")
            keys = encoded and cjson.decode(encoded) or keys
        end
    end
    local encoded_public = keys[kid]
    if not encoded_public then return false end
    return verify_remote(token)
end

local token, has_session_cookie = read_session_cookie()
if not has_session_cookie then return end
if not token or #token > chunk_size * max_chunks then return reject() end

local first_dot = token:find(".", 1, true)
local second_dot = first_dot and token:find(".", first_dot + 1, true)
if not first_dot or not second_dot or token:find(".", second_dot + 1, true) then
    return reject()
end

local encoded_header = token:sub(1, first_dot - 1)
local encoded_payload = token:sub(first_dot + 1, second_dot - 1)
local encoded_signature = token:sub(second_dot + 1)
local header_json = b64url_decode(encoded_header)
local payload_json = b64url_decode(encoded_payload)
local signature = b64url_decode(encoded_signature)
if not header_json or not payload_json or not signature then return reject() end

local header = cjson.decode(header_json)
local payload = cjson.decode(payload_json)
if type(header) ~= "table" or header.alg ~= algorithm or header.typ ~= "JWT"
    or type(payload) ~= "table" or type(payload.sub) ~= "string"
    or type(payload.exp) ~= "number" or payload.exp <= ngx.time() then
    return reject()
end

local signing_input = encoded_header .. "." .. encoded_payload
local verified, status
if algorithm == "HS256" then
    if #signature ~= 32 then return reject() end
    verified, status = verify_remote(token)
elseif algorithm == "ML-DSA-87" then
    verified, status = verify_mldsa87(signing_input, signature, header.kid, token)
else
    ngx.log(ngx.ERR, "unsupported configured session JWS algorithm: ", algorithm)
    return ngx.exit(ngx.HTTP_SERVICE_UNAVAILABLE)
end
if status == "unavailable" then
    ngx.status = ngx.HTTP_SERVICE_UNAVAILABLE
    ngx.say('{"error":"session verification unavailable"}')
    return ngx.exit(ngx.HTTP_SERVICE_UNAVAILABLE)
end
if not verified then return reject() end

ngx.ctx.qprotect_session_subject = payload.sub
