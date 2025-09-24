package com.asusoftware.User_api.user.service;

import com.asusoftware.User_api.security.JwtService;
import com.asusoftware.User_api.user.UserDtoMapper;
import com.asusoftware.User_api.user.model.Role;
import com.asusoftware.User_api.user.model.User;
import com.asusoftware.User_api.user.model.dto.*;
import com.asusoftware.User_api.user.repository.RoleRepository;
import com.asusoftware.User_api.user.repository.UserRepository;
import com.google.api.client.googleapis.auth.oauth2.GoogleIdToken;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.*;

@Service
@RequiredArgsConstructor
public class UserService {

    private final UserRepository users;
    private final RoleRepository roles;
    private final PasswordEncoder encoder;
    private final JwtService jwt;
    private final AccountFlowService accountFlow;          // pentru mail verify/reset flows
    private final GoogleIdTokenVerifierService googleVerifier; // verifică Google ID Token

    /* ===================== AUTH CORE ===================== */

    @Transactional
    public AuthResponse register(RegisterRequest req) {
        String email = norm(req.email());
        if (users.existsByEmailIgnoreCase(email)) {
            throw new IllegalStateException("Email already in use");
        }
        var u = User.builder()
                .email(email)
                .displayName(req.displayName())
                .passwordHash(encoder.encode(req.password()))
                .emailVerified(false)
                .createdAt(Instant.now())
                .updatedAt(Instant.now())
                .build();
        u = users.save(u);

        // trimite mail de verificare (Thymeleaf template)
        accountFlow.sendVerificationEmail(u);

        var roleCodes = roles.findCodesByUserId(u.getId());
        var pair = jwt.issueAccessAndRefresh(u, roleCodes);
        return new AuthResponse(pair.accessToken(), pair.refreshToken(), UserDtoMapper.of(u, roleCodes));
    }

    @Transactional(readOnly = true)
    public AuthResponse login(LoginRequest req) {
        var u = users.findByEmailIgnoreCase(norm(req.email()))
                .orElseThrow(() -> new IllegalArgumentException("Invalid credentials"));
        if (u.getPasswordHash() == null || !encoder.matches(req.password(), u.getPasswordHash())) {
            throw new IllegalArgumentException("Invalid credentials");
        }
        var roleCodes = roles.findCodesByUserId(u.getId());
        var pair = jwt.issueAccessAndRefresh(u, roleCodes);
        return new AuthResponse(pair.accessToken(), pair.refreshToken(), UserDtoMapper.of(u, roleCodes));
    }

    @Transactional
    public AuthResponse googleLogin(GoogleLoginRequest req) {
        GoogleIdToken.Payload payload = googleVerifier.verify(req.idToken());
        String sub = payload.getSubject();
        String email = norm(payload.getEmail());
        String name = (String) payload.get("name");
        String picture = (String) payload.get("picture");

        User u = users.findByGoogleSub(sub).orElse(null);
        if (u == null) {
            u = users.findByEmailIgnoreCase(email).orElse(null);
            if (u == null) {
                u = User.builder()
                        .email(email)
                        .displayName(name)
                        .avatarUrl(picture)
                        .emailVerified(true)
                        .googleSub(sub)
                        .createdAt(Instant.now())
                        .updatedAt(Instant.now())
                        .build();
            } else {
                // cont existent pe email: leagă Google
                u.setGoogleSub(sub);
                if (!u.isEmailVerified()) u.setEmailVerified(true);
            }
            u = users.save(u);
        }

        var roleCodes = roles.findCodesByUserId(u.getId());
        var pair = jwt.issueAccessAndRefresh(u, roleCodes);
        return new AuthResponse(pair.accessToken(), pair.refreshToken(), UserDtoMapper.of(u, roleCodes));
    }

    @Transactional(readOnly = true)
    public AuthResponse refresh(String refreshToken) {
        var parsed = jwt.parseAndValidateRefresh(refreshToken);
        var userId = UUID.fromString(parsed.getBody().getSubject());
        var u = users.findById(userId).orElseThrow();
        // jjwt a verificat exp și semnătura; JwtService verifică și tokenVersion
        var roleCodes = roles.findCodesByUserId(u.getId());
        var pair = jwt.issueAccessAndRefresh(u, roleCodes);
        return new AuthResponse(pair.accessToken(), pair.refreshToken(), UserDtoMapper.of(u, roleCodes));
    }

    @Transactional
    public void logoutAll(UUID userId) {
        var u = users.findById(userId).orElseThrow();
        u.setTokenVersion(u.getTokenVersion() + 1); // invalidează toate token-urile curente
        users.save(u);
    }

    /* ===================== PROFILE ===================== */

    @Transactional
    public UserDto updateProfile(UUID userId, UpdateProfileRequest req) {
        var u = users.findById(userId).orElseThrow();
        if (req.displayName() != null) u.setDisplayName(req.displayName().trim());
        if (req.avatarUrl() != null) u.setAvatarUrl(req.avatarUrl().trim());
        users.save(u);
        var roleCodes = roles.findCodesByUserId(userId);
        return UserDtoMapper.of(u, roleCodes);
    }

    @Transactional
    public void changePassword(UUID userId, ChangePasswordRequest req) {
        var u = users.findById(userId).orElseThrow();
        if (u.getPasswordHash() == null || !encoder.matches(req.oldPassword(), u.getPasswordHash())) {
            throw new IllegalArgumentException("Old password mismatch");
        }
        u.setPasswordHash(encoder.encode(req.newPassword()));
        // (opțional) invalidează toate token-urile după schimbarea parolei:
        u.setTokenVersion(u.getTokenVersion() + 1);
        users.save(u);
    }

    /* ===================== ROLES ===================== */

    @Transactional
    public UserDto assignRole(UUID userId, String roleCode) {
        var u = users.findById(userId).orElseThrow();
        Role r = roles.findById(roleCode).orElseThrow(() -> new IllegalArgumentException("Role not found: " + roleCode));
        u.addRole(r);
        users.save(u);
        var roleCodes = roles.findCodesByUserId(userId);
        return UserDtoMapper.of(u, roleCodes);
    }

    @Transactional
    public UserDto removeRole(UUID userId, String roleCode) {
        var u = users.findById(userId).orElseThrow();
        Role r = roles.findById(roleCode).orElseThrow(() -> new IllegalArgumentException("Role not found: " + roleCode));
        u.removeRole(r);
        users.save(u);
        var roleCodes = roles.findCodesByUserId(userId);
        return UserDtoMapper.of(u, roleCodes);
    }

    /* ===================== HELPERS ===================== */

    private String norm(String email) { return email == null ? null : email.trim().toLowerCase(); }
}
