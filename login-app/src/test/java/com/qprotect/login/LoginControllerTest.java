package com.qprotect.login;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.util.Map;
import org.junit.jupiter.api.Test;

class LoginControllerTest {
  private final LoginController controller = new LoginController();

  @Test
  void echoRejectsCrossOriginRequestEvenWhenForwardedHostClaimsMatch() {
    HttpServletRequest request = mock(HttpServletRequest.class);
    HttpServletResponse response = mock(HttpServletResponse.class);
    when(request.getHeader("Origin")).thenReturn("https://attacker.example");
    when(request.getHeader("Host")).thenReturn("login.example");
    when(request.getHeader("X-Forwarded-Host")).thenReturn("attacker.example");
    when(request.getScheme()).thenReturn("https");

    Map<String, Object> result = controller.echo(Map.of("message", "test"), request, response);

    verify(response).setStatus(403);
    assertEquals("origin not allowed", result.get("error"));
  }

  @Test
  void echoAcceptsTheRequestHostOriginPair() {
    HttpServletRequest request = mock(HttpServletRequest.class);
    HttpServletResponse response = mock(HttpServletResponse.class);
    when(request.getHeader("Origin")).thenReturn("https://login.example");
    when(request.getHeader("Host")).thenReturn("login.example");
    when(request.getScheme()).thenReturn("https");

    Map<String, Object> result = controller.echo(Map.of("message", "test"), request, response);

    assertEquals("received", result.get("status"));
  }
}
