package com.qprotect.login;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.net.URI;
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

@RestController
public class LoginController {
  private static final String COOKIE_NAME = "QPROTECT_SESSION";
  private static final String USERNAME = System.getenv().getOrDefault("DEMO_USERNAME", "");
  private static final String PASSWORD_HASH = System.getenv().getOrDefault("DEMO_PASSWORD_BCRYPT", "");
  private static final String SIGNING_SECRET = System.getenv().getOrDefault("QPROTECT_SESSION_JWS_HMAC_KEY", "");
  private static final BCryptPasswordEncoder PASSWORD_ENCODER = new BCryptPasswordEncoder();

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
    if (USERNAME.isBlank() || PASSWORD_HASH.isBlank() || signingKey() == null) {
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
    String token = signPayload(payload);
    ResponseCookie cookie = ResponseCookie.from(COOKIE_NAME, token)
        .httpOnly(true).secure(true).sameSite("Strict").path("/")
        .maxAge(900).build();
    response.setHeader(HttpHeaders.SET_COOKIE, cookie.toString());

    Map<String, Object> result = new LinkedHashMap<>();
    result.put("authenticated", true);
    result.put("username", USERNAME);
    result.put("expiresInSeconds", 900);
    return result;
  }

  @GetMapping(value = "/api/health", produces = MediaType.APPLICATION_JSON_VALUE)
  public Map<String, Object> health() {
    Map<String, Object> result = new LinkedHashMap<>();
    result.put("status", "healthy");
    result.put("service", "login-app");
    result.put("time", Instant.now().toString());
    return result;
  }

  @GetMapping(value = "/api/workload", produces = MediaType.APPLICATION_JSON_VALUE)
  public Map<String, Object> workload() {
    Map<String, Object> result = new LinkedHashMap<>();
    result.put("status", "reachable");
    result.put("service", "demo-workload-api");
    result.put("operations", Arrays.asList("session", "health", "echo"));
    result.put("time", Instant.now().toString());
    return result;
  }

  @PostMapping(value = "/api/echo", produces = MediaType.APPLICATION_JSON_VALUE)
  public Map<String, Object> echo(@RequestParam Map<String, String> payload) {
    Map<String, Object> result = new LinkedHashMap<>();
    result.put("status", "received");
    result.put("payload", payload);
    result.put("time", Instant.now().toString());
    return result;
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
    if (request.getCookies() == null) return null;
    Cookie cookie = Arrays.stream(request.getCookies()).filter(c -> COOKIE_NAME.equals(c.getName())).findFirst().orElse(null);
    if (cookie == null) return null;
    try {
      String[] parts = cookie.getValue().split("\\.");
      if (parts.length != 3) return null;
      String signingInput = parts[0] + "." + parts[1];
      if (!constantTimeEquals(sign(parts[0], parts[1]), parts[2])) return null;
      String payload = new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8);
      long exp = Long.parseLong(payload.replaceAll(".*\"exp\":(\\d+).*", "$1"));
      if (exp <= Instant.now().getEpochSecond()) return null;
      return payload.replaceAll(".*\"sub\":\"([^\"]+)\".*", "$1");
    } catch (Exception exception) {
      return null;
    }
  }

  private String signPayload(String payload) {
    String header = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";
    String encodedHeader = Base64.getUrlEncoder().withoutPadding().encodeToString(header.getBytes(StandardCharsets.UTF_8));
    String encodedPayload = Base64.getUrlEncoder().withoutPadding().encodeToString(payload.getBytes(StandardCharsets.UTF_8));
    return encodedHeader + "." + encodedPayload + "." + sign(encodedHeader, encodedPayload);
  }

  private String sign(String encodedHeader, String encodedPayload) {
    try {
      Mac mac = Mac.getInstance("HmacSHA256");
      mac.init(new SecretKeySpec(signingKey(), "HmacSHA256"));
      return Base64.getUrlEncoder().withoutPadding().encodeToString(mac.doFinal((encodedHeader + "." + encodedPayload).getBytes(StandardCharsets.UTF_8)));
    } catch (Exception exception) {
      throw new IllegalStateException(exception);
    }
  }

  private byte[] signingKey() {
    if (SIGNING_SECRET.isBlank()) return null;
    try {
      byte[] key = Base64.getDecoder().decode(SIGNING_SECRET);
      return key.length >= 32 ? key : null;
    } catch (IllegalArgumentException exception) {
      return null;
    }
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
