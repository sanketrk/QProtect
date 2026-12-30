package com.qprotect.login;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.net.URI;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.LinkOption;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.Security;
import java.security.Signature;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseCookie;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import java.security.PublicKey;
import java.security.MessageDigest;
import java.nio.file.attribute.FileTime;
import java.util.concurrent.ConcurrentHashMap;

@RestController
public class LoginController {
  private static final String SESSION_ALGORITHM = System.getenv().getOrDefault("QPROTECT_SESSION_ALGORITHM", "ML-DSA-65");
  private static final System.Logger LOGGER = System.getLogger(LoginController.class.getName());
  private static final String JWS_ISSUER = System.getenv().getOrDefault("QPROTECT_SESSION_ISSUER", "qprotect-login-app");
  private static final String JWS_AUDIENCE = System.getenv().getOrDefault("QPROTECT_SESSION_AUDIENCE", "qprotect-session-proxy");
  private static final String COOKIE_NAME = "HS256".equals(SESSION_ALGORITHM)
      ? "QPROTECT_SESSION_HS256" : "QPROTECT_SESSION_MLDSA65";
  private static final int COOKIE_CHUNK_SIZE = 3000;
  private static final int MAX_COOKIE_CHUNKS = 4;
  private static final String USERNAME = System.getenv().getOrDefault("DEMO_USERNAME", "");
  private static final String PASSWORD_HASH = System.getenv().getOrDefault("DEMO_PASSWORD_BCRYPT", "");
  private static final Path SIGNING_KEYS_DIR = signingKeysDirectory();
  private static final String SIGNING_KEY_ID = "HS256".equals(SESSION_ALGORITHM)
      ? System.getenv().getOrDefault("QPROTECT_SESSION_HS256_KID", "")
      : System.getenv().getOrDefault("QPROTECT_SESSION_JWS_KEY_ID", "login-session-65");
  private static final BCryptPasswordEncoder PASSWORD_ENCODER = new BCryptPasswordEncoder();
  private static final String DUMMY_PASSWORD_HASH = createDummyPasswordHash();
  private static final ObjectMapper JSON = new ObjectMapper();
  private static final MlDsaKeyMaterial ML_DSA_KEYS = "ML-DSA-65".equals(SESSION_ALGORITHM) ? loadMlDsaKeyMaterial() : null;
  private static final Pkcs11HmacMaterial HS256_KEYS = "HS256".equals(SESSION_ALGORITHM) ? loadPkcs11HmacMaterial() : null;
  private static final ConcurrentHashMap<String, CachedPublicKey> PUBLIC_KEYS = new ConcurrentHashMap<>();

  @GetMapping(value = "/api/session", produces = MediaType.APPLICATION_JSON_VALUE)
  public Map<String, Object> session(HttpServletRequest request) {
    String subject = subjectFromCookie(request);
    Map<String, Object> result = new LinkedHashMap<>();
    result.put("authenticated", subject != null);
    result.put("subject", subject);
    result.put("scheme", request.getScheme());
    result.put("host", request.getServerName());
    result.put("remoteAddress", request.getRemoteAddr());
    result.put("qprotectTlsProtocol", request.getHeader("X-QProtect-TLS-Protocol"));
    result.put("qprotectTlsCipher", request.getHeader("X-QProtect-TLS-Cipher"));
    result.put("qprotectTlsCurve", request.getHeader("X-QProtect-TLS-Curve"));
    result.put("time", Instant.now().toString());
    return result;
  }

  @GetMapping(value = "/.well-known/jwks.json", produces = MediaType.APPLICATION_JSON_VALUE)
  public Map<String, Object> jwks(HttpServletResponse response) {
    try {
      if (!"ML-DSA-65".equals(SESSION_ALGORITHM)) {
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
        return Map.of("keys", List.of());
      }
      List<Map<String, Object>> keys = new ArrayList<>();
      try (var directories = Files.list(SIGNING_KEYS_DIR)) {
        for (Path directory : directories.filter(Files::isDirectory).sorted(Comparator.naturalOrder()).toList()) {
          String keyId = directory.getFileName().toString();
          if (!validKeyId(keyId)) continue;
          Path publicPath = directory.resolve("ml_dsa_65.pub");
          if (!Files.isRegularFile(publicPath)) continue;
          try {
            keys.add(jwk(keyId, publicKeyFor(keyId, publicPath).rawPublicKey()));
          } catch (Exception exception) {
            LOGGER.log(System.Logger.Level.WARNING, "Skipping invalid public signing key {0}", keyId);
          }
        }
      }
      if (keys.isEmpty()) throw new IOException("no ML-DSA-65 public keys found");
      response.setHeader(HttpHeaders.CACHE_CONTROL, "public, max-age=300");
      return Map.of("keys", keys);
    } catch (Exception exception) {
      response.setStatus(503);
      return Map.of("error", "signing key set is unavailable");
    }
  }

  @PostMapping(value = "/api/login", produces = MediaType.APPLICATION_JSON_VALUE)
  public Map<String, Object> login(
      @RequestParam String username,
      @RequestParam String password,
      HttpServletRequest request,
      HttpServletResponse response) {
    if (username.length() > 128 || password.length() > 256) {
      response.setStatus(400);
      return Map.of("authenticated", false, "error", "credential input is too long");
    }
    if (!sameOrigin(request)) {
      response.setStatus(403);
      return Map.of("authenticated", false, "error", "origin not allowed");
    }
    if (USERNAME.isBlank() || !validPasswordHash(PASSWORD_HASH) || !signingConfigured()) {
      response.setStatus(503);
      return Map.of("authenticated", false, "error", "authentication is not configured");
    }
    boolean usernameMatches = MessageDigest.isEqual(
        USERNAME.getBytes(StandardCharsets.UTF_8), username.getBytes(StandardCharsets.UTF_8));
    String comparisonHash = usernameMatches ? PASSWORD_HASH : DUMMY_PASSWORD_HASH;
    boolean passwordMatches;
    try {
      passwordMatches = PASSWORD_ENCODER.matches(password, comparisonHash);
    } catch (IllegalArgumentException exception) {
      LOGGER.log(System.Logger.Level.ERROR, "DEMO_PASSWORD_BCRYPT is invalid");
      response.setStatus(503);
      return Map.of("authenticated", false, "error", "authentication is not configured");
    }
    if (!usernameMatches || !passwordMatches) {
      response.setStatus(401);
      return Map.of("authenticated", false, "error", "invalid credentials");
    }

    long now = Instant.now().getEpochSecond();
    try {
      Map<String, Object> claims = new LinkedHashMap<>();
      claims.put("iss", JWS_ISSUER);
      claims.put("aud", JWS_AUDIENCE);
      claims.put("sub", USERNAME);
      claims.put("iat", now);
      claims.put("exp", now + 900);
      setChunkedCookies(signPayload(claims), response);
    } catch (Exception exception) {
      response.setStatus(503);
      return Map.of("authenticated", false, "error", "session signing is unavailable");
    }

    Map<String, Object> result = new LinkedHashMap<>();
    result.put("authenticated", true);
    result.put("username", USERNAME);
    result.put("expiresInSeconds", 900);
    return result;
  }

  @PostMapping(value = "/api/logout", produces = MediaType.APPLICATION_JSON_VALUE)
  public Map<String, Object> logout(HttpServletRequest request, HttpServletResponse response) {
    if (!sameOrigin(request)) {
      response.setStatus(403);
      return Map.of("authenticated", false, "error", "origin not allowed");
    }
    clearCookie(COOKIE_NAME, response);
    String alternateCookieName = "HS256".equals(SESSION_ALGORITHM)
        ? "QPROTECT_SESSION_MLDSA65" : "QPROTECT_SESSION_HS256";
    clearCookie(alternateCookieName, response);
    for (int index = 0; index < MAX_COOKIE_CHUNKS; index++) {
      clearCookie(COOKIE_NAME + "_" + index, response);
      clearCookie(alternateCookieName + "_" + index, response);
    }
    response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
    return Map.of("authenticated", false);
  }

  @GetMapping(value = "/api/health", produces = MediaType.APPLICATION_JSON_VALUE)
  public Map<String, Object> health() {
    return Map.of("status", "healthy", "service", "login-app", "time", Instant.now().toString());
  }

  @GetMapping(value = "/api/workload", produces = MediaType.APPLICATION_JSON_VALUE)
  public Map<String, Object> workload() {
    return Map.of("status", "reachable", "service", "demo-workload-api",
        "operations", Arrays.asList("session", "health", "echo"), "time", Instant.now().toString());
  }

  @PostMapping(value = "/api/echo", produces = MediaType.APPLICATION_JSON_VALUE)
  public Map<String, Object> echo(@RequestParam Map<String, String> payload,
      HttpServletRequest request, HttpServletResponse response) {
    if (!sameOrigin(request)) {
      response.setStatus(403);
      return Map.of("error", "origin not allowed");
    }
    return Map.of("status", "received", "payload", payload, "time", Instant.now().toString());
  }

  private boolean sameOrigin(HttpServletRequest request) {
    String origin = request.getHeader("Origin");
    if (origin == null || origin.isBlank()) return false;
    try {
      URI originUri = URI.create(origin);
      String scheme = request.getScheme();
      String hostHeader = request.getHeader("Host");
      String host = hostHeader == null ? "" : hostHeader.split(":")[0];
      return scheme.equals(originUri.getScheme()) && host.equalsIgnoreCase(originUri.getHost());
    } catch (Exception exception) {
      return false;
    }
  }

  private String subjectFromCookie(HttpServletRequest request) {
    try {
      String token = readChunkedCookie(request);
      if (token == null) return null;
      String[] parts = token.split("\\.", -1);
      if (parts.length != 3) return null;
      Map<String, Object> header = JSON.readValue(Base64.getUrlDecoder().decode(parts[0]), new TypeReference<>() {});
      Map<String, Object> claims = JSON.readValue(Base64.getUrlDecoder().decode(parts[1]), new TypeReference<>() {});
      if (!SESSION_ALGORITHM.equals(header.get("alg")) || !"JWT".equals(header.get("typ"))) return null;
      Object keyId = header.get("kid");
      byte[] signature = Base64.getUrlDecoder().decode(parts[2]);
      boolean valid = keyId instanceof String && SIGNING_KEY_ID.equals(keyId)
          && verifySignature(parts[0] + "." + parts[1], signature);
      Object issuer = claims.get("iss");
      Object audience = claims.get("aud");
      Object expiry = claims.get("exp");
      Object issuedAt = claims.get("iat");
      Object notBefore = claims.get("nbf");
      Object subject = claims.get("sub");
      long now = Instant.now().getEpochSecond();
      if (!valid || !JWS_ISSUER.equals(issuer) || !JWS_AUDIENCE.equals(audience)
          || !(expiry instanceof Number) || ((Number) expiry).longValue() <= now
          || !(issuedAt instanceof Number) || ((Number) issuedAt).longValue() > now + 30
          || ((Number) expiry).longValue() - ((Number) issuedAt).longValue() > 900
          || ((Number) issuedAt).longValue() < now - 900
          || (notBefore != null && (!(notBefore instanceof Number)
              || ((Number) notBefore).longValue() > now + 30))
          || !(subject instanceof String)) return null;
      return (String) subject;
    } catch (Exception exception) {
      return null;
    }
  }

  private String readChunkedCookie(HttpServletRequest request) {
    Cookie[] cookies = request.getCookies();
    if (cookies == null) return null;
    Map<Integer, String> chunks = new TreeMap<>();
    for (Cookie cookie : cookies) {
      String name = cookie.getName();
      if (name.startsWith(COOKIE_NAME + "_")) {
        String suffix = name.substring(COOKIE_NAME.length() + 1);
        if (!suffix.matches("[0-9]")) return null;
        int index = Integer.parseInt(suffix);
        if (index >= MAX_COOKIE_CHUNKS || chunks.putIfAbsent(index, cookie.getValue()) != null) return null;
      }
    }
    if (chunks.isEmpty()) return null;
    StringBuilder token = new StringBuilder();
    for (int index = 0; index < chunks.size(); index++) {
      String chunk = chunks.get(index);
      if (chunk == null || chunk.length() > COOKIE_CHUNK_SIZE) return null;
      token.append(chunk);
    }
    return token.toString();
  }

  private String signPayload(Map<String, Object> claims) throws IOException {
    Map<String, Object> headerClaims = Map.of(
        "alg", SESSION_ALGORITHM, "kid", SIGNING_KEY_ID, "typ", "JWT");
    String header = Base64.getUrlEncoder().withoutPadding()
        .encodeToString(JSON.writeValueAsBytes(headerClaims));
    String encodedPayload = Base64.getUrlEncoder().withoutPadding()
        .encodeToString(JSON.writeValueAsBytes(claims));
    String signingInput = header + "." + encodedPayload;
    try {
      if ("HS256".equals(SESSION_ALGORITHM)) {
        Mac mac = Mac.getInstance("HmacSHA256", HS256_KEYS.provider());
        mac.init(HS256_KEYS.key());
        byte[] signed = mac.doFinal(signingInput.getBytes(StandardCharsets.US_ASCII));
        return signingInput + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(signed);
      }
      Signature signature = Signature.getInstance("ML-DSA");
      signature.initSign(ML_DSA_KEYS.privateKey());
      signature.update(signingInput.getBytes(StandardCharsets.US_ASCII));
      byte[] signed = signature.sign();
      if (signed.length != 3309) throw new IllegalStateException("unexpected ML-DSA-65 signature size");
      return signingInput + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(signed);
    } catch (Exception exception) {
      throw new IllegalStateException("ML-DSA-65 signing failed", exception);
    }
  }

  private boolean verifySignature(String signingInput, byte[] signatureBytes) {
    if ("HS256".equals(SESSION_ALGORITHM)) {
      if (signatureBytes.length != 32 || HS256_KEYS == null) return false;
      try {
        Mac mac = Mac.getInstance("HmacSHA256", HS256_KEYS.provider());
        mac.init(HS256_KEYS.key());
        return MessageDigest.isEqual(mac.doFinal(signingInput.getBytes(StandardCharsets.US_ASCII)), signatureBytes);
      } catch (Exception exception) {
        return false;
      }
    }
    return verifyMlDsa(SIGNING_KEY_ID, signingInput, signatureBytes);
  }

  private boolean verifyMlDsa(String keyId, String signingInput, byte[] signatureBytes) {
    if (!validKeyId(keyId) || signatureBytes.length != 3309) return false;
    try {
      Path publicPath = SIGNING_KEYS_DIR.resolve(keyId).resolve("ml_dsa_65.pub");
      PublicKey publicKey = publicKeyFor(keyId, publicPath).publicKey();
      Signature verifier = Signature.getInstance("ML-DSA");
      verifier.initVerify(publicKey);
      verifier.update(signingInput.getBytes(StandardCharsets.US_ASCII));
      return verifier.verify(signatureBytes);
    } catch (Exception exception) {
      return false;
    }
  }

  private boolean signingConfigured() {
    return "HS256".equals(SESSION_ALGORITHM) ? HS256_KEYS != null
        : "ML-DSA-65".equals(SESSION_ALGORITHM) && ML_DSA_KEYS != null;
  }

  private static Pkcs11HmacMaterial loadPkcs11HmacMaterial() {
    String configPath = System.getenv("QPROTECT_PKCS11_JAVA_CONFIG");
    String pinPath = System.getenv("QPROTECT_PKCS11_PIN_FILE");
    String alias = System.getenv("QPROTECT_PKCS11_KEY_LABEL");
    if (configPath == null || configPath.isBlank() || pinPath == null || pinPath.isBlank()
        || alias == null || alias.isBlank()) {
      LOGGER.log(System.Logger.Level.ERROR, "HS256 PKCS#11 settings are incomplete; login will return 503");
      return null;
    }
    char[] pin = null;
    try {
      Path configFile = Path.of(configPath);
      Path pinFile = Path.of(pinPath);
      if (!configFile.isAbsolute() || !Files.isRegularFile(configFile, LinkOption.NOFOLLOW_LINKS)
          || !pinFile.isAbsolute() || !Files.isRegularFile(pinFile, LinkOption.NOFOLLOW_LINKS)
          || Files.size(pinFile) <= 0 || Files.size(pinFile) > 4096
          || (Files.getPosixFilePermissions(pinFile).stream()
          .anyMatch(permission -> permission.name().startsWith("OTHERS_")
              || permission == java.nio.file.attribute.PosixFilePermission.GROUP_WRITE
              || permission == java.nio.file.attribute.PosixFilePermission.GROUP_EXECUTE))) {
        throw new IOException("PKCS#11 PIN file must be a private regular file");
      }
      pin = Files.readString(pinFile, StandardCharsets.UTF_8).stripTrailing().toCharArray();
      if (pin.length == 0 || pin.length > 4096) throw new IOException("PKCS#11 PIN length is invalid");
      Provider base = Security.getProvider("SunPKCS11");
      if (base == null) throw new IOException("JDK SunPKCS11 provider is unavailable");
      Provider provider = base.configure(configFile.toString());
      Security.addProvider(provider);
      KeyStore keyStore = KeyStore.getInstance("PKCS11", provider);
      keyStore.load(null, pin);
      var key = keyStore.getKey(alias, null);
      if (!(key instanceof SecretKey)) throw new IOException("PKCS#11 alias is not a secret key");
      Mac mac = Mac.getInstance("HmacSHA256", provider);
      mac.init((SecretKey) key);
      if (mac.doFinal("QProtect HS256 PKCS#11 key check".getBytes(StandardCharsets.US_ASCII)).length != 32) {
        throw new IOException("PKCS#11 key does not support HMAC-SHA-256");
      }
      return new Pkcs11HmacMaterial(provider, (SecretKey) key);
    } catch (Exception exception) {
      LOGGER.log(System.Logger.Level.ERROR, "HS256 PKCS#11 key is unavailable; login will return 503");
      return null;
    } finally {
      if (pin != null) Arrays.fill(pin, '\0');
    }
  }

  private static String createDummyPasswordHash() {
    int strength = 10;
    if (PASSWORD_HASH.matches("\\$2[aby]\\$[0-9]{2}\\$.*")) {
      try {
        strength = Math.max(4, Math.min(16, Integer.parseInt(PASSWORD_HASH.substring(4, 6))));
      } catch (NumberFormatException ignored) {
        strength = 10;
      }
    }
    return new BCryptPasswordEncoder(strength).encode(UUID.randomUUID().toString());
  }

  private static boolean validPasswordHash(String hash) {
    if (hash == null || !hash.matches("\\$2[aby]\\$[0-9]{2}\\$[./A-Za-z0-9]{53}")) return false;
    int strength = Integer.parseInt(hash.substring(4, 6));
    return strength >= 10 && strength <= 16;
  }

  private static MlDsaKeyMaterial loadMlDsaKeyMaterial() {
    if (!validKeyId(SIGNING_KEY_ID)) {
      LOGGER.log(System.Logger.Level.ERROR,
          "ML-DSA-65 signing key ID is invalid; login and JWKS will return 503");
      return null;
    }
    Path base = SIGNING_KEYS_DIR.toAbsolutePath().normalize();
    Path directory = base.resolve(SIGNING_KEY_ID).normalize();
    if (!directory.startsWith(base)) throw new IllegalStateException("invalid ML-DSA signing key path");
    try {
      byte[] privateDer = readPem(directory.resolve("ml_dsa_65.key"), "PRIVATE KEY");
      KeyFactory factory = KeyFactory.getInstance("ML-DSA");
      PrivateKey privateKey = factory.generatePrivate(new PKCS8EncodedKeySpec(privateDer));
      byte[] rawPublicKey = readPublicKey(directory.resolve("ml_dsa_65.pub"));
      if (rawPublicKey.length != 1952) {
        throw new IllegalStateException("configured public key is not ML-DSA-65");
      }

      byte[] challenge = "QProtect ML-DSA-65 key-pair check".getBytes(StandardCharsets.US_ASCII);
      Signature signer = Signature.getInstance("ML-DSA");
      signer.initSign(privateKey);
      signer.update(challenge);
      byte[] proof = signer.sign();
      if (proof.length != 3309) throw new IllegalStateException("configured private key is not ML-DSA-65");
      Signature verifier = Signature.getInstance("ML-DSA");
      verifier.initVerify(KeyFactory.getInstance("ML-DSA")
          .generatePublic(new X509EncodedKeySpec(readPem(directory.resolve("ml_dsa_65.pub"), "PUBLIC KEY"))));
      verifier.update(challenge);
      if (!verifier.verify(proof)) throw new IllegalStateException("ML-DSA signing keys do not match");
      return new MlDsaKeyMaterial(privateKey, rawPublicKey);
    } catch (Exception exception) {
      LOGGER.log(System.Logger.Level.ERROR,
          "ML-DSA-65 signing keys are unavailable; login and JWKS will return 503");
      return null;
    }
  }

  private static Path signingKeysDirectory() {
    try {
      return Path.of(System.getenv().getOrDefault("QPROTECT_SIGNING_KEYS", "/etc/qprotect/signing"));
    } catch (RuntimeException exception) {
      LOGGER.log(System.Logger.Level.ERROR,
          "QPROTECT_SIGNING_KEYS is invalid; login and JWKS will return 503");
      return Path.of("/qprotect-invalid-signing-path");
    }
  }

  private static synchronized CachedPublicKey publicKeyFor(String keyId, Path path) throws Exception {
    FileTime modified = Files.getLastModifiedTime(path);
    long size = Files.size(path);
    CachedPublicKey cached = PUBLIC_KEYS.get(keyId);
    if (cached != null && cached.modified().equals(modified) && cached.size() == size) return cached;
    byte[] encoded = readPem(path, "PUBLIC KEY");
    PublicKey publicKey = KeyFactory.getInstance("ML-DSA")
        .generatePublic(new X509EncodedKeySpec(encoded));
    byte[] raw = subjectPublicKey(publicKey.getEncoded());
    if (raw.length != 1952) throw new IOException("public key is not ML-DSA-65");
    CachedPublicKey loaded = new CachedPublicKey(modified, size, publicKey, raw);
    PUBLIC_KEYS.put(keyId, loaded);
    return loaded;
  }

  private static boolean validKeyId(String keyId) {
    return keyId != null && keyId.matches("[A-Za-z0-9_-]{1,128}");
  }

  private static byte[] readPublicKey(Path path) throws Exception {
    byte[] encoded = readPem(path, "PUBLIC KEY");
    PublicKey publicKey = KeyFactory.getInstance("ML-DSA").generatePublic(new X509EncodedKeySpec(encoded));
    byte[] raw = subjectPublicKey(publicKey.getEncoded());
    if (raw.length != 1952) throw new IOException("public key is not ML-DSA-65");
    return raw;
  }

  private static Map<String, Object> jwk(String keyId, byte[] publicKey) {
    return Map.of(
        "kty", "AKP",
        "alg", "ML-DSA-65",
        "kid", keyId,
        "pub", Base64.getUrlEncoder().withoutPadding().encodeToString(publicKey),
        "use", "sig",
        "key_ops", List.of("verify"));
  }

  private static byte[] readPem(Path path, String label) throws IOException {
    String pem = Files.readString(path, StandardCharsets.US_ASCII).trim();
    String begin = "-----BEGIN " + label + "-----";
    String end = "-----END " + label + "-----";
    if (!pem.startsWith(begin) || !pem.endsWith(end)) {
      throw new IOException("unexpected PEM encoding in " + path.getFileName());
    }
    String encoded = pem.substring(begin.length(), pem.length() - end.length()).replaceAll("\\s", "");
    return Base64.getDecoder().decode(encoded);
  }

  private static byte[] subjectPublicKey(byte[] subjectPublicKeyInfo) throws IOException {
    DerReader document = new DerReader(subjectPublicKeyInfo);
    DerElement sequence = document.read();
    if (sequence.tag() != 0x30 || document.hasRemaining()) throw new IOException("invalid SubjectPublicKeyInfo");
    DerReader fields = new DerReader(sequence.value());
    DerElement algorithm = fields.read();
    DerElement bitString = fields.read();
    if (algorithm.tag() != 0x30 || bitString.tag() != 0x03 || fields.hasRemaining()
        || bitString.value().length != 1953 || bitString.value()[0] != 0) {
      throw new IOException("invalid ML-DSA-65 public key encoding");
    }
    return Arrays.copyOfRange(bitString.value(), 1, bitString.value().length);
  }

  private record MlDsaKeyMaterial(PrivateKey privateKey, byte[] publicKeyBytes) {}

  private record Pkcs11HmacMaterial(Provider provider, SecretKey key) {}

  private record CachedPublicKey(FileTime modified, long size, PublicKey publicKey, byte[] rawPublicKey) {}

  private record DerElement(int tag, byte[] value) {}

  private static final class DerReader {
    private final byte[] encoded;
    private int offset;

    private DerReader(byte[] encoded) {
      this.encoded = encoded;
    }

    private boolean hasRemaining() {
      return offset != encoded.length;
    }

    private DerElement read() throws IOException {
      if (offset + 2 > encoded.length) throw new IOException("truncated DER element");
      int tag = encoded[offset++] & 0xff;
      int firstLength = encoded[offset++] & 0xff;
      int length;
      if ((firstLength & 0x80) == 0) {
        length = firstLength;
      } else {
        int count = firstLength & 0x7f;
        if (count == 0 || count > 4 || offset + count > encoded.length) {
          throw new IOException("invalid DER length");
        }
        length = 0;
        for (int index = 0; index < count; index++) {
          length = (length << 8) | (encoded[offset++] & 0xff);
        }
        if (length < 128) throw new IOException("noncanonical DER length");
      }
      if (length < 0 || offset + length > encoded.length) throw new IOException("truncated DER value");
      byte[] value = Arrays.copyOfRange(encoded, offset, offset + length);
      offset += length;
      return new DerElement(tag, value);
    }
  }

  private void setChunkedCookies(String token, HttpServletResponse response) {
    clearCookie(COOKIE_NAME, response);
    String legacyCookieName = "HS256".equals(SESSION_ALGORITHM) ? "QPROTECT_SESSION_MLDSA65" : "QPROTECT_SESSION_HS256";
    clearCookie(legacyCookieName, response);
    if (token.isBlank() || token.length() > COOKIE_CHUNK_SIZE * MAX_COOKIE_CHUNKS) {
      throw new IllegalStateException("session JWS is too large to fit in cookies");
    }
    int count = (token.length() + COOKIE_CHUNK_SIZE - 1) / COOKIE_CHUNK_SIZE;
    for (int index = 0; index < MAX_COOKIE_CHUNKS; index++) {
      String name = COOKIE_NAME + "_" + index;
      ResponseCookie cookie = index < count
          ? ResponseCookie.from(name, token.substring(index * COOKIE_CHUNK_SIZE, Math.min(token.length(), (index + 1) * COOKIE_CHUNK_SIZE)))
              .httpOnly(true).secure(true).sameSite("Strict").path("/").maxAge(900).build()
          : ResponseCookie.from(name, "").httpOnly(true).secure(true).sameSite("Strict").path("/").maxAge(0).build();
      response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString());
    }
  }

  private void clearCookie(String name, HttpServletResponse response) {
    ResponseCookie cookie = ResponseCookie.from(name, "").httpOnly(true).secure(true)
        .sameSite("Strict").path("/").maxAge(0).build();
    response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString());
  }

}
