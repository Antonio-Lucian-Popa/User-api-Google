package com.asusoftware.User_api.user.model.dto;

public record AuthResponse(String accessToken, String refreshToken, UserDto user) {}
