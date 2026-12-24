package mflix.config;

import jakarta.servlet.DispatcherType;
import mflix.api.security.JWTAuthEntryPoint;
import mflix.api.security.JWTAuthenticationFilter;
import mflix.api.services.TokenAuthenticationService;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.BeanIds;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

@Configuration
@EnableWebSecurity
public class WebSecurityConfig {

  @Bean
  public PasswordEncoder passwordEncoder() {
    return new BCryptPasswordEncoder();
  }

  @Bean
  public SecurityFilterChain securityFilterChain(
      HttpSecurity http, JWTAuthEntryPoint unauthorizedHandler, TokenAuthenticationService authService)
      throws Exception {
    JWTAuthenticationFilter authFilter = new JWTAuthenticationFilter();
    authFilter.setAuthService(authService);
    String[] staticPaths = {
        "/", "/index.html", "/favicon.ico", "/manifest.json", "/asset-manifest.json",
        "/service-worker.js", "/precache-manifest.*.js", "/static/**"
    };
    return http.csrf(AbstractHttpConfigurer::disable)
        .exceptionHandling(exceptions -> exceptions.authenticationEntryPoint(unauthorizedHandler))
        .sessionManagement(sessions -> sessions.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
        .authorizeHttpRequests(requests -> requests
            .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
            .requestMatchers(HttpMethod.OPTIONS, "/**").permitAll()
            .requestMatchers("/api/v1/movies/**", "/api/v1/user/login", "/api/v1/user/register",
                "/api/v1/user/make-admin").permitAll()
            .requestMatchers(HttpMethod.GET, staticPaths).permitAll()
            .requestMatchers(HttpMethod.HEAD, staticPaths).permitAll()
            .anyRequest().authenticated())
        .addFilterBefore(authFilter, UsernamePasswordAuthenticationFilter.class)
        .build();
  }

  @Bean(name = BeanIds.AUTHENTICATION_MANAGER)
  public AuthenticationManager authenticationManager(
      UserDetailsService userDetailsService, PasswordEncoder passwordEncoder) {
    DaoAuthenticationProvider provider = new DaoAuthenticationProvider(userDetailsService);
    provider.setPasswordEncoder(passwordEncoder);
    return new ProviderManager(provider);
  }
}
