package mflix.api.services;

import java.security.SecureRandom;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class TokenAuthenticationServiceTest {

  @Test
  void aConfiguredKeyAllowsTokensToSurviveRestarts() {
    byte[] keyBytes = new byte[64];
    new SecureRandom().nextBytes(keyBytes);
    String secret = Base64.getEncoder().encodeToString(keyBytes);
    TokenAuthenticationService issuer = new TokenAuthenticationService(60_000, secret);
    TokenAuthenticationService verifier = new TokenAuthenticationService(60_000, secret);
    MockHttpServletRequest request = new MockHttpServletRequest();
    request.addHeader("Authorization", issuer.mintJWTHeader("viewer@example.test"));

    assertEquals("viewer@example.test", verifier.getAuthentication(request).getName());
  }

  @Test
  void aGeneratedKeyIsScopedToTheServiceInstance() {
    TokenAuthenticationService issuer = new TokenAuthenticationService(60_000, "");
    TokenAuthenticationService verifier = new TokenAuthenticationService(60_000, "");
    String header = issuer.mintJWTHeader("viewer@example.test");

    assertEquals("viewer@example.test", issuer.getAuthenticationUser(header));
    assertNull(verifier.getAuthenticationUser(header));
  }

  @Test
  void expiredTokensAreRejected() {
    TokenAuthenticationService service = new TokenAuthenticationService(-60_000, "");

    assertNull(service.getAuthenticationUser(service.mintJWTHeader("viewer@example.test")));
  }
}
