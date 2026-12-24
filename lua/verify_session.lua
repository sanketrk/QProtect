local cjson = require "cjson.safe"
local ffi = require "ffi"

ffi.cdef[[
typedef struct evp_md_st EVP_MD;
typedef struct evp_pkey_st EVP_PKEY;
typedef struct evp_pkey_ctx_st EVP_PKEY_CTX;
typedef struct evp_md_ctx_st EVP_MD_CTX;
typedef struct bio_st BIO;
const EVP_MD *EVP_sha256(void);
unsigned char *HMAC(const EVP_MD *evp_md, const void *key, int key_len,
                    const unsigned char *d, size_t n,
                    unsigned char *md, unsigned int *md_len);
int CRYPTO_memcmp(const void *a, const void *b, size_t len);
BIO *BIO_new_file(const char *filename, const char *mode);
int BIO_free(BIO *bio);
EVP_PKEY *PEM_read_bio_PUBKEY(BIO *bio, EVP_PKEY **key, void *callback, void *userdata);
void EVP_PKEY_free(EVP_PKEY *key);
EVP_MD_CTX *EVP_MD_CTX_new(void);
void EVP_MD_CTX_free(EVP_MD_CTX *ctx);
int EVP_DigestVerifyInit(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx, const EVP_MD *type,
                         void *engine, EVP_PKEY *pkey);
int EVP_DigestVerify(EVP_MD_CTX *ctx, const unsigned char *signature, size_t signature_len,
                     const unsigned char *data, size_t data_len);
]]

local crypto = ffi.load("/opt/openssl-3.5.9/lib64/libcrypto.so")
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

local function verify_hs256(signing_input, signature)
    local secret = os.getenv("QPROTECT_SESSION_JWS_HMAC_KEY")
    local key = secret and ngx.decode_base64(secret) or nil
    if not key or #key < 32 then
        ngx.log(ngx.ERR, "session HMAC key is missing or invalid")
        return nil, "unavailable"
    end
    if #signature ~= 32 then return false end
    local digest = ffi.new("unsigned char[32]")
    local digest_len = ffi.new("unsigned int[1]")
    local result = crypto.HMAC(crypto.EVP_sha256(), key, #key,
        signing_input, #signing_input, digest, digest_len)
    return result ~= nil and digest_len[0] == 32
        and crypto.CRYPTO_memcmp(digest, signature, 32) == 0
end

local function verify_mldsa87(signing_input, signature, kid)
    local expected_kid = os.getenv("QPROTECT_SESSION_JWS_KEY_ID")
    local public_key_path = os.getenv("QPROTECT_SESSION_JWS_PUBLIC_KEY")
    if not expected_kid or expected_kid == "" or not public_key_path or public_key_path == "" then
        ngx.log(ngx.ERR, "ML-DSA session public key configuration is missing")
        return nil, "unavailable"
    end
    if kid ~= expected_kid or #signature ~= 4627 then return false end
    local bio = crypto.BIO_new_file(public_key_path, "r")
    if bio == nil then
        ngx.log(ngx.ERR, "could not open ML-DSA session public key")
        return nil, "unavailable"
    end
    local public_key = crypto.PEM_read_bio_PUBKEY(bio, nil, nil, nil)
    crypto.BIO_free(bio)
    if public_key == nil then
        ngx.log(ngx.ERR, "could not parse ML-DSA session public key")
        return nil, "unavailable"
    end
    local ctx = crypto.EVP_MD_CTX_new()
    if ctx == nil then
        crypto.EVP_PKEY_free(public_key)
        return nil, "unavailable"
    end
    local initialized = crypto.EVP_DigestVerifyInit(ctx, nil, nil, nil, public_key) == 1
    local verified = initialized and crypto.EVP_DigestVerify(ctx, signature, #signature,
        signing_input, #signing_input) == 1
    crypto.EVP_MD_CTX_free(ctx)
    crypto.EVP_PKEY_free(public_key)
    return verified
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
    verified, status = verify_hs256(signing_input, signature)
elseif algorithm == "ML-DSA-87" then
    verified, status = verify_mldsa87(signing_input, signature, header.kid)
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
