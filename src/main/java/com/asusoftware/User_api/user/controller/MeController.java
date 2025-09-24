package com.asusoftware.User_api.user.controller;

import com.asusoftware.User_api.user.model.dto.ChangePasswordRequest;
import com.asusoftware.User_api.user.model.dto.UpdateProfileRequest;
import com.asusoftware.User_api.user.model.dto.UserDto;
import com.asusoftware.User_api.user.service.UserService;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.util.UUID;

@RestController
@RequestMapping("/users/me")
@RequiredArgsConstructor
public class MeController {
    private final UserService users;

    @PutMapping
    public UserDto update(@AuthenticationPrincipal(expression = "principal") String userId,
                          @RequestBody UpdateProfileRequest req) {
        return users.updateProfile(UUID.fromString(userId), req);
    }

    @PostMapping("/change-password")
    public void changePassword(@AuthenticationPrincipal(expression = "principal") String userId,
                               @RequestBody ChangePasswordRequest req) {
        users.changePassword(UUID.fromString(userId), req);
    }
}
