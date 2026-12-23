local cjson = require "cjson.safe"
local ffi = require "ffi"

ffi.cdef[[
typedef struct evp_md_st EVP_MD;
const EVP_MD *EVP_sha256(void);
unsigned char *HMAC(const EVP_MD *evp_md, const void *key, int key_len,
                    const unsigned char *d, size_t n,
                    unsigned char *md, unsigned int *md_len);
int CRYPTO_memcmp(const void *a, const void *b, size_t len);
]]

local crypto = ffi.load("/opt/openssl-3.5.9/lib64/libcrypto.so")
local cookie_name = "QPROTECT_SESSION"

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

local raw_cookie = ngx.var.cookie_QPROTECT_SESSION
if not raw_cookie or raw_cookie == "" then
    return
end

local first_dot = raw_cookie:find(".", 1, true)
local second_dot = first_dot and raw_cookie:find(".", first_dot + 1, true)
if not first_dot or not second_dot or raw_cookie:find(".", second_dot + 1, true) then
    return reject()
end

local encoded_header = raw_cookie:sub(1, first_dot - 1)
local encoded_payload = raw_cookie:sub(first_dot + 1, second_dot - 1)
local encoded_signature = raw_cookie:sub(second_dot + 1)
local header_json = b64url_decode(encoded_header)
local payload_json = b64url_decode(encoded_payload)
local signature = b64url_decode(encoded_signature)
if not header_json or not payload_json or not signature or #signature ~= 32 then
    return reject()
end

local header = cjson.decode(header_json)
local payload = cjson.decode(payload_json)
if type(header) ~= "table" or header.alg ~= "HS256" or header.typ ~= "JWT"
    or type(payload) ~= "table" or type(payload.sub) ~= "string"
    or type(payload.exp) ~= "number" or payload.exp <= ngx.time() then
    return reject()
end

local secret = os.getenv("QPROTECT_SESSION_JWS_HMAC_KEY")
local key = secret and ngx.decode_base64(secret) or nil
if not key or #key < 32 then
    ngx.log(ngx.ERR, "session verification key is missing or invalid")
    ngx.status = ngx.HTTP_SERVICE_UNAVAILABLE
    ngx.say('{"error":"session verification unavailable"}')
    return ngx.exit(ngx.HTTP_SERVICE_UNAVAILABLE)
end

local signing_input = encoded_header .. "." .. encoded_payload
local digest = ffi.new("unsigned char[32]")
local digest_len = ffi.new("unsigned int[1]")
local result = crypto.HMAC(crypto.EVP_sha256(), key, #key, signing_input, #signing_input, digest, digest_len)
if result == nil or digest_len[0] ~= 32
    or crypto.CRYPTO_memcmp(digest, signature, 32) ~= 0 then
    return reject()
end

ngx.ctx.qprotect_session_subject = payload.sub
