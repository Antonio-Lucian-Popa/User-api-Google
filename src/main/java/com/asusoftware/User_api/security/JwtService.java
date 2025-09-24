package com.asusoftware.User_api.security;

import com.asusoftware.User_api.user.model.User;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.List;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class JwtService {

    @Value("${app.jwt.secret}") private String secret;
    @Value("${app.jwt.issuer}") private String issuer;

    // TTL-urile pentru linkuri (configurează în application.yml)
    @Value("${app.jwt.verifyTtlHours:48}") private long verifyTtlHours;
    @Value("${app.jwt.resetTtlMinutes:30}") private long resetTtlMinutes;

    private Key key() {
        // secret trebuie să aibă cel puțin 32 de caractere pentru HS256
        return Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
    }

    public Jws<Claims> parse(String jwt) {
        return Jwts.parserBuilder().setSigningKey(key()).build().parseClaimsJws(jwt);
    }

    /** Token pentru confirmarea emailului: typ=verify, v=emailVerificationVersion */
    public String createVerifyEmailToken(UUID userId, int emailVerificationVersion) {
        Instant now = Instant.now();
        return Jwts.builder()
                .setSubject(userId.toString())
                .setIssuer(issuer)
                .setIssuedAt(Date.from(now))
                .setExpiration(Date.from(now.plus(verifyTtlHours, ChronoUnit.HOURS)))
                .claim("typ", "verify")
                .claim("v", emailVerificationVersion)
                .signWith(key(), SignatureAlgorithm.HS256)
                .compact();
    }

    /** Token pentru reset parolă: typ=reset, rv=resetVersion */
    public String createResetPasswordToken(UUID userId, int resetVersion) {
        Instant now = Instant.now();
        return Jwts.builder()
                .setSubject(userId.toString())
                .setIssuer(issuer)
                .setIssuedAt(Date.from(now))
                .setExpiration(Date.from(now.plus(resetTtlMinutes, ChronoUnit.MINUTES)))
                .claim("typ", "reset")
                .claim("rv", resetVersion)
                .signWith(key(), SignatureAlgorithm.HS256)
                .compact();
    }
}
