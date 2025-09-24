package com.asusoftware.User_api.user.model.dto;

public record UserDto(String id, String email, String displayName, boolean emailVerified, String avatarUrl, java.util.List<String> roles) {}

