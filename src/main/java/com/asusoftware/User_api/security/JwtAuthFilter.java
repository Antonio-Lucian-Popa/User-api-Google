package com.asusoftware.User_api.security;

import com.asusoftware.User_api.user.repository.UserRepository;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;

@RequiredArgsConstructor
public class JwtAuthFilter extends OncePerRequestFilter {

    private final JwtService jwtService;
    private final UserRepository userRepository;

    // Opțional: endpoints pe care să NU le verifici (permitAll în SecurityConfig oricum)
    private static final Set<String> SKIP_PATHS = Set.of(
            "/auth/login", "/auth/register", "/auth/google",
            "/auth/verify-email", "/auth/resend-verification",
            "/auth/forgot", "/auth/reset"
    );

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) throws ServletException {
        String path = request.getRequestURI();
        if ("OPTIONS".equalsIgnoreCase(request.getMethod())) return true; // CORS preflight
        // dacă vrei, poți lăsa filtrul să ruleze mereu; SecurityConfig va decide accesul.
        return false && SKIP_PATHS.stream().anyMatch(path::startsWith);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {

        String authHeader = request.getHeader(HttpHeaders.AUTHORIZATION);

        if (!StringUtils.hasText(authHeader) || !authHeader.startsWith("Bearer ")) {
            filterChain.doFilter(request, response);
            return;
        }

        String token = authHeader.substring(7);

        try {
            Jws<Claims> jws = jwtService.parse(token);
            Claims claims = jws.getBody();

            // (opțional) asigură-te că e un ACCESS token
            Object typ = claims.get("typ");
            if (typ != null && !"access".equals(typ.toString())) {
                unauthorized(response, "invalid_token_type");
                return;
            }

            String sub = claims.getSubject();
            if (!StringUtils.hasText(sub)) {
                unauthorized(response, "invalid_subject");
                return;
            }

            UUID userId = UUID.fromString(sub);

            // verifică expirarea (de regulă jjwt aruncă deja, dar dublu-check nu strică)
            Date exp = claims.getExpiration();
            if (exp == null || exp.toInstant().isBefore(Instant.now())) {
                unauthorized(response, "token_expired");
                return;
            }

            // verifică tokenVersion din JWT vs DB
            Integer tvClaim = safeInt(claims.get("tv"));
            if (tvClaim == null) {
                unauthorized(response, "missing_token_version");
                return;
            }

            var userOpt = userRepository.findById(userId);
            if (userOpt.isEmpty()) {
                unauthorized(response, "user_not_found");
                return;
            }
            var user = userOpt.get();
            if (user.getTokenVersion() != tvClaim) {
                unauthorized(response, "token_revoked");
                return;
            }

            // Construiește autoritățile din claim-ul "roles": ["USER","ADMIN"]
            @SuppressWarnings("unchecked")
            List<String> roles = (List<String>) claims.getOrDefault("roles", Collections.emptyList());
            var authorities = roles.stream()
                    .filter(Objects::nonNull)
                    .map(String::valueOf)
                    .map(r -> r.startsWith("ROLE_") ? r : "ROLE_" + r)
                    .map(SimpleGrantedAuthority::new)
                    .toList();

            // Setează autentificarea în context (principal = userId.toString())
            var authentication = new UsernamePasswordAuthenticationToken(
                    userId.toString(), null, authorities
            );
            authentication.setDetails(buildDetailsFromRequest(request));
            SecurityContextHolder.getContext().setAuthentication(authentication);

            filterChain.doFilter(request, response);

        } catch (Exception e) {
            // Ex: semnătură invalidă, token corupt etc.
            unauthorized(response, "invalid_token");
        }
    }

    private Map<String, Object> buildDetailsFromRequest(HttpServletRequest request) {
        Map<String, Object> details = new HashMap<>();
        details.put("ip", request.getRemoteAddr());
        details.put("ua", Optional.ofNullable(request.getHeader("User-Agent")).orElse(""));
        return details;
    }

    private Integer safeInt(Object o) {
        if (o == null) return null;
        if (o instanceof Integer i) return i;
        if (o instanceof Long l) return Math.toIntExact(l);
        if (o instanceof String s) try { return Integer.parseInt(s); } catch (NumberFormatException ignored) {}
        return null;
    }

    private void unauthorized(HttpServletResponse response, String error) throws IOException {
        if (response.isCommitted()) return;
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        String body = """
      {"error":"%s"}
      """.formatted(error);
        response.getOutputStream().write(body.getBytes(StandardCharsets.UTF_8));
    }
}
