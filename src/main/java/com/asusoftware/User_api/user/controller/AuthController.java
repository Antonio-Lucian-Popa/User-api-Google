package com.asusoftware.User_api.user.controller;

import com.asusoftware.User_api.user.model.dto.AuthResponse;
import com.asusoftware.User_api.user.model.dto.GoogleLoginRequest;
import com.asusoftware.User_api.user.model.dto.LoginRequest;
import com.asusoftware.User_api.user.model.dto.RegisterRequest;
import com.asusoftware.User_api.user.service.UserService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.util.UUID;

@RestController
@RequestMapping("/auth")
@RequiredArgsConstructor
public class AuthController {

    private final UserService users;

    @PostMapping("/register")
    public AuthResponse register(@RequestBody @Valid RegisterRequest req) { return users.register(req); }

    @PostMapping("/login")
    public AuthResponse login(@RequestBody @Valid LoginRequest req) { return users.login(req); }

    @PostMapping("/google")
    public AuthResponse google(@RequestBody @Valid GoogleLoginRequest req) { return users.googleLogin(req); }

    @PostMapping("/refresh")
    public AuthResponse refresh(@RequestHeader("X-Refresh-Token") String refreshToken) { return users.refresh(refreshToken); }

    @PostMapping("/logout-all")
    public void logoutAll(@AuthenticationPrincipal(expression = "principal") String userId) {
        users.logoutAll(UUID.fromString(userId));
    }
}
