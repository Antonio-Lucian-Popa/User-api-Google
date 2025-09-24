package com.asusoftware.User_api.user;


import com.asusoftware.User_api.user.model.User;
import com.asusoftware.User_api.user.model.dto.UserDto;

import java.util.List;

public class UserDtoMapper {
    public static UserDto of(User u, List<String> roles) {
        return new UserDto(
                u.getId().toString(),
                u.getEmail(),
                u.getDisplayName(),
                u.isEmailVerified(),
                u.getAvatarUrl(),
                roles
        );
    }
}