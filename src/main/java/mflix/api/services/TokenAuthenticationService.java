package mflix.api.services;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import mflix.api.models.UserPrincipal;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;

import static java.util.Collections.emptyList;

@Service
public class TokenAuthenticationService {

  private static final String TOKEN_PREFIX = "Bearer ";
  private static final String HEADER_STRING = "Authorization";
  private static final JwsHeader JWT_HEADER = JwsHeader.with(MacAlgorithm.HS512).build();
  private static final Logger log = LoggerFactory.getLogger(TokenAuthenticationService.class);

  private final long jwtExpirationInMs;
  private final NimbusJwtEncoder jwtEncoder;
  private final NimbusJwtDecoder jwtDecoder;

  public TokenAuthenticationService(
      @Value("${jwtExpirationInMs}") long jwtExpirationInMs,
      @Value("${jwtSecret:${MFLIX_JWT_SECRET:}}") String jwtSecret) {
    this.jwtExpirationInMs = jwtExpirationInMs;
    SecretKey signingKey = createSigningKey(jwtSecret);
    this.jwtEncoder = NimbusJwtEncoder.withSecretKey(signingKey).algorithm(MacAlgorithm.HS512).build();
    this.jwtDecoder = NimbusJwtDecoder.withSecretKey(signingKey).macAlgorithm(MacAlgorithm.HS512).build();
    JwtTimestampValidator timestamps = new JwtTimestampValidator(Duration.ZERO);
    timestamps.setAllowEmptyExpiryClaim(false);
    this.jwtDecoder.setJwtValidator(timestamps);
  }

  private static SecretKey createSigningKey(String encodedSecret) {
    byte[] keyBytes;
    if (encodedSecret.isBlank()) {
      keyBytes = new byte[64];
      new SecureRandom().nextBytes(keyBytes);
    } else {
      keyBytes = Base64.getDecoder().decode(encodedSecret);
      if (keyBytes.length < 64) {
        throw new IllegalArgumentException(
            "The JWT signing secret must be at least 64 bytes after Base64 decoding");
      }
    }
    return new SecretKeySpec(keyBytes, "HmacSHA512");
  }

  public String mintJWTHeader(String username) {
    JwtClaimsSet claims = JwtClaimsSet.builder()
        .subject(username)
        .expiresAt(Instant.now().plusMillis(jwtExpirationInMs))
        .build();
    return TOKEN_PREFIX + jwtEncoder.encode(JwtEncoderParameters.from(JWT_HEADER, claims)).getTokenValue();
  }

  public void addAuthentication(HttpServletResponse res, String username) {
    res.addHeader(HEADER_STRING, mintJWTHeader(username));
  }

  private String trimToken(String token) {
    return token.startsWith(TOKEN_PREFIX) ? token.substring(TOKEN_PREFIX.length()).trim() : token.trim();
  }

  public String getAuthenticationUser(String token) {
    try {
      return jwtDecoder.decode(trimToken(token)).getSubject();
    } catch (JwtException | IllegalArgumentException e) {
      log.debug("Cannot validate user token");
      return null;
    }
  }

  public Authentication getAuthentication(HttpServletRequest request) {
    String token = request.getHeader(HEADER_STRING);
    if (token != null) {
      String user = getAuthenticationUser(token);
      return user != null ? new UsernamePasswordAuthenticationToken(user, null, emptyList()) : null;
    }
    return null;
  }

  public String generateToken(Authentication authentication) {
    UserPrincipal userPrincipal = (UserPrincipal) authentication.getPrincipal();
    Instant now = Instant.now();
    JwtClaimsSet claims = JwtClaimsSet.builder()
        .subject(userPrincipal.getEmail())
        .issuedAt(now)
        .expiresAt(now.plusMillis(jwtExpirationInMs))
        .build();
    return jwtEncoder.encode(JwtEncoderParameters.from(JWT_HEADER, claims)).getTokenValue();
  }
}
