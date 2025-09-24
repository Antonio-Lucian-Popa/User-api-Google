package com.asusoftware.User_api.user.controller;

import com.asusoftware.User_api.user.model.dto.AssignRoleRequest;
import com.asusoftware.User_api.user.model.dto.UserDto;
import com.asusoftware.User_api.user.service.UserService;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.UUID;

@RestController
@RequestMapping("/admin/users")
@RequiredArgsConstructor
public class AdminUserController {
    private final UserService users;

    @PostMapping("/{id}/roles")
    @PreAuthorize("hasRole('ADMIN')")
    public UserDto assign(@PathVariable UUID id, @RequestBody AssignRoleRequest req) {
        return users.assignRole(id, req.roleCode());
    }

    @DeleteMapping("/{id}/roles/{roleCode}")
    @PreAuthorize("hasRole('ADMIN')")
    public UserDto remove(@PathVariable UUID id, @PathVariable String roleCode) {
        return users.removeRole(id, roleCode);
    }
}
