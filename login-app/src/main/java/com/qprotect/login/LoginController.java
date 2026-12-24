package com.qprotect.login;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseCookie;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestClient;

@RestController
public class LoginController {
  private static final String JWS_ALGORITHM = System.getenv().getOrDefault("QPROTECT_SESSION_JWS_ALGORITHM", "HS256");
  private static final String COOKIE_NAME = "QPROTECT_SESSION_"
      + (JWS_ALGORITHM.equals("ML-DSA-87") ? "MLDSA87" : "HS256");
  private static final String LEGACY_COOKIE_NAME = "QPROTECT_SESSION";
  private static final int COOKIE_CHUNK_SIZE = 3000;
  private static final int MAX_COOKIE_CHUNKS = 4;
  private static final String USERNAME = System.getenv().getOrDefault("DEMO_USERNAME", "");
  private static final String PASSWORD_HASH = System.getenv().getOrDefault("DEMO_PASSWORD_BCRYPT", "");
  private static final String HMAC_SECRET = System.getenv().getOrDefault("QPROTECT_SESSION_JWS_HMAC_KEY", "");
  private static final String SIGNER_URL = System.getenv().getOrDefault("QPROTECT_SESSION_SIGNER_URL", "http://qprotect-pqc-signer:9445");
  private static final String VERIFIER_URL = System.getenv().getOrDefault("QPROTECT_SESSION_VERIFIER_URL", "http://qprotect-pqc-verifier:9446");
  private static final String SIGNING_KEY_ID = System.getenv().getOrDefault("QPROTECT_SESSION_JWS_KEY_ID", "login-session-1");
  private static final BCryptPasswordEncoder PASSWORD_ENCODER = new BCryptPasswordEncoder();
  private static final ObjectMapper JSON = new ObjectMapper();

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
    if (!JWS_ALGORITHM.equals("ML-DSA-87")) {
      response.setHeader(HttpHeaders.CACHE_CONTROL, "public, max-age=300");
      return Map.of("keys", List.of());
    }
    try {
      Map<?, ?> document = RestClient.create(SIGNER_URL).get()
          .uri("/.well-known/jwks.json").retrieve().body(Map.class);
      if (document == null || !(document.get("keys") instanceof List<?>)) {
        response.setStatus(503);
        return Map.of("error", "signing key set is unavailable");
      }
      response.setHeader(HttpHeaders.CACHE_CONTROL, "public, max-age=300");
      @SuppressWarnings("unchecked")
      Map<String, Object> result = (Map<String, Object>) document;
      return result;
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
    if (!sameOrigin(request)) {
      response.setStatus(403);
      return Map.of("authenticated", false, "error", "origin not allowed");
    }
    if (USERNAME.isBlank() || PASSWORD_HASH.isBlank() || !signingConfigured()) {
      response.setStatus(503);
      return Map.of("authenticated", false, "error", "authentication is not configured");
    }
    if (!USERNAME.equals(username) || !PASSWORD_ENCODER.matches(password, PASSWORD_HASH)) {
      response.setStatus(401);
      return Map.of("authenticated", false, "error", "invalid credentials");
    }

    long now = Instant.now().getEpochSecond();
    String payload = "{\"sub\":\"" + escape(USERNAME) + "\",\"iat\":" + now + ",\"exp\":" + (now + 900)
        + ",\"jti\":\"" + UUID.randomUUID() + "\"}";
    try {
      setChunkedCookies(signPayload(payload), response);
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
    // Clear every supported session-cookie family so switching algorithms or
    // demo ports cannot leave an older session cookie behind in the browser.
    for (String prefix : List.of("QPROTECT_SESSION_HS256", "QPROTECT_SESSION_MLDSA87")) {
      for (int index = 0; index < MAX_COOKIE_CHUNKS; index++) {
        clearCookie(prefix + "_" + index, response);
      }
    }
    clearCookie(LEGACY_COOKIE_NAME, response);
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
  public Map<String, Object> echo(@RequestParam Map<String, String> payload) {
    return Map.of("status", "received", "payload", payload, "time", Instant.now().toString());
  }

  private boolean sameOrigin(HttpServletRequest request) {
    String origin = request.getHeader("Origin");
    if (origin == null || origin.isBlank()) return false;
    try {
      URI originUri = URI.create(origin);
      String forwardedProto = request.getHeader("X-Forwarded-Proto");
      String forwardedHost = request.getHeader("X-Forwarded-Host");
      String scheme = forwardedProto == null || forwardedProto.isBlank() ? request.getScheme() : forwardedProto;
      String hostHeader = forwardedHost == null || forwardedHost.isBlank() ? request.getHeader("Host") : forwardedHost;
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
      if (!JWS_ALGORITHM.equals(header.get("alg")) || !"JWT".equals(header.get("typ"))) return null;
      boolean valid = JWS_ALGORITHM.equals("HS256")
          ? constantTimeEquals(sign(parts[0], parts[1]), parts[2])
          : JWS_ALGORITHM.equals("ML-DSA-87") && verifyWithVerifier(token);
      Object expiry = claims.get("exp");
      Object subject = claims.get("sub");
      if (!valid || !(expiry instanceof Number) || ((Number) expiry).longValue() <= Instant.now().getEpochSecond()
          || !(subject instanceof String)) return null;
      return (String) subject;
    } catch (Exception exception) {
      return null;
    }
  }

  private String readChunkedCookie(HttpServletRequest request) {
    Cookie[] cookies = request.getCookies();
    if (cookies == null) return null;
    String legacy = null;
    Map<Integer, String> chunks = new TreeMap<>();
    for (Cookie cookie : cookies) {
      String name = cookie.getName();
      if (LEGACY_COOKIE_NAME.equals(name) && JWS_ALGORITHM.equals("HS256")) {
        if (legacy != null) return null;
        legacy = cookie.getValue();
      } else if (name.startsWith(COOKIE_NAME + "_")) {
        String suffix = name.substring(COOKIE_NAME.length() + 1);
        if (!suffix.matches("[0-9]")) return null;
        int index = Integer.parseInt(suffix);
        if (index >= MAX_COOKIE_CHUNKS || chunks.putIfAbsent(index, cookie.getValue()) != null) return null;
      }
    }
    if (legacy != null) return chunks.isEmpty() ? legacy : null;
    if (chunks.isEmpty()) return null;
    StringBuilder token = new StringBuilder();
    for (int index = 0; index < chunks.size(); index++) {
      String chunk = chunks.get(index);
      if (chunk == null || chunk.length() > COOKIE_CHUNK_SIZE) return null;
      token.append(chunk);
    }
    return token.toString();
  }

  private String signPayload(String payload) {
    if (JWS_ALGORITHM.equals("ML-DSA-87")) {
      Map<?, ?> result = RestClient.create(SIGNER_URL).post().uri("/sign")
          .contentType(MediaType.APPLICATION_JSON)
          .body(Map.of("algorithm", JWS_ALGORITHM, "key_id", SIGNING_KEY_ID, "payload", payload))
          .retrieve().body(Map.class);
      if (result == null || !JWS_ALGORITHM.equals(result.get("algorithm"))
          || !SIGNING_KEY_ID.equals(result.get("key_id")) || !(result.get("jws") instanceof String)) {
        throw new IllegalStateException("signer returned an invalid response");
      }
      return (String) result.get("jws");
    }
    String header = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";
    String encodedHeader = Base64.getUrlEncoder().withoutPadding().encodeToString(header.getBytes(StandardCharsets.UTF_8));
    String encodedPayload = Base64.getUrlEncoder().withoutPadding().encodeToString(payload.getBytes(StandardCharsets.UTF_8));
    return encodedHeader + "." + encodedPayload + "." + sign(encodedHeader, encodedPayload);
  }

  private boolean verifyWithVerifier(String token) {
    Map<?, ?> result = RestClient.create(VERIFIER_URL).post().uri("/verify")
        .contentType(MediaType.APPLICATION_JSON).body(Map.of("jws", token))
        .retrieve().body(Map.class);
    return result != null && Boolean.TRUE.equals(result.get("valid"))
        && JWS_ALGORITHM.equals(result.get("algorithm"))
        && SIGNING_KEY_ID.equals(result.get("key_id"));
  }

  private String sign(String encodedHeader, String encodedPayload) {
    try {
      Mac mac = Mac.getInstance("HmacSHA256");
      mac.init(new SecretKeySpec(signingKey(), "HmacSHA256"));
      return Base64.getUrlEncoder().withoutPadding().encodeToString(
          mac.doFinal((encodedHeader + "." + encodedPayload).getBytes(StandardCharsets.UTF_8)));
    } catch (Exception exception) {
      throw new IllegalStateException(exception);
    }
  }

  private byte[] signingKey() {
    if (HMAC_SECRET.isBlank()) return null;
    try {
      byte[] key = Base64.getDecoder().decode(HMAC_SECRET);
      return key.length >= 32 ? key : null;
    } catch (IllegalArgumentException exception) {
      return null;
    }
  }

  private boolean signingConfigured() {
    if (JWS_ALGORITHM.equals("HS256")) return signingKey() != null;
    return JWS_ALGORITHM.equals("ML-DSA-87") && !SIGNER_URL.isBlank() && !SIGNING_KEY_ID.isBlank();
  }

  private void setChunkedCookies(String token, HttpServletResponse response) {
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

  private boolean constantTimeEquals(String left, String right) {
    if (left.length() != right.length()) return false;
    int result = 0;
    for (int i = 0; i < left.length(); i++) result |= left.charAt(i) ^ right.charAt(i);
    return result == 0;
  }

  private String escape(String value) {
    return value.replace("\\", "\\\\").replace("\"", "\\\"");
  }
}
