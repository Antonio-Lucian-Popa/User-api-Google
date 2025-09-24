package com.asusoftware.User_api.user.service;

import com.asusoftware.User_api.security.JwtService;
import com.asusoftware.User_api.user.model.User;
import com.asusoftware.User_api.user.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class AccountFlowService {

    private final UserRepository users;
    private final JwtService jwt;
    private final TemplatedMailService mail;
    @Value("${app.baseUrl}") String baseUrl; // ex: https://your-frontend.com

    /* ========= VERIFY EMAIL ========= */

    @Transactional
    public void sendVerificationEmail(User user) {
        String token = jwt.createVerifyEmailToken(user.getId(), user.getEmailVerificationVersion());
        String verifyUrl = baseUrl + "/auth/verify-email?token=" + URLEncoder.encode(token, StandardCharsets.UTF_8);
        Map<String,Object> model = Map.of(
                "displayName", Optional.ofNullable(user.getDisplayName()).orElse(""),
                "verifyUrl", verifyUrl,
                "expiresHours", 48
        );
        mail.sendHtml(user.getEmail(), "Confirmă adresa de email", "email/verify-email", model);
    }

    @Transactional
    public void verifyEmail(String token) {
        var claims = jwt.parse(token).getBody();
        if (!"verify".equals(claims.get("typ"))) throw new IllegalArgumentException("Invalid token type");
        UUID userId = UUID.fromString(claims.getSubject());
        int v = (Integer) claims.get("v");

        var user = users.findById(userId).orElseThrow();
        if (user.getEmailVerificationVersion() != v) throw new IllegalStateException("Verification link outdated");
        user.setEmailVerified(true);
        users.save(user);
    }

    @Transactional
    public void resendVerification(String email) {
        var user = users.findByEmailIgnoreCase(email).orElseThrow();
        if (Boolean.TRUE.equals(user.isEmailVerified())) return; // deja verificat -> silent OK
        // Opțional: bump version ca să invalidezi linkuri vechi
        user.setEmailVerificationVersion(user.getEmailVerificationVersion() + 1);
        users.save(user);
        sendVerificationEmail(user);
    }

    /* ========= FORGOT / RESET PASSWORD ========= */

    @Transactional
    public void sendResetPassword(String email) {
        var userOpt = users.findByEmailIgnoreCase(email);
        // Pentru securitate, nu dezvălui dacă nu există (no-op)
        if (userOpt.isEmpty()) return;

        var user = userOpt.get();
        String token = jwt.createResetPasswordToken(user.getId(), user.getResetVersion());
        String resetUrl = baseUrl + "/auth/reset?token=" + URLEncoder.encode(token, StandardCharsets.UTF_8);
        Map<String,Object> model = Map.of(
                "displayName", Optional.ofNullable(user.getDisplayName()).orElse(""),
                "resetUrl", resetUrl,
                "expiresMinutes", 30
        );
        mail.sendHtml(user.getEmail(), "Resetează parola", "email/reset-password", model);
    }

    @Transactional
    public void resetPassword(String token, String newPassword, PasswordEncoder encoder) {
        var claims = jwt.parse(token).getBody();
        if (!"reset".equals(claims.get("typ"))) throw new IllegalArgumentException("Invalid token type");
        UUID userId = UUID.fromString(claims.getSubject());
        int rv = (Integer) claims.get("rv");

        var user = users.findById(userId).orElseThrow();
        if (user.getResetVersion() != rv) throw new IllegalStateException("Reset link outdated");

        user.setPasswordHash(encoder.encode(newPassword));
        // invalidează linkul folosit + toate linkurile emise anterior
        user.setResetVersion(user.getResetVersion() + 1);
        // opțional: invalidează și toate token-urile de autentificare curente:
        // user.setTokenVersion(user.getTokenVersion() + 1);
        users.save(user);
    }
}
