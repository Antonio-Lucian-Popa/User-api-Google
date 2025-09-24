package com.asusoftware.User_api.user.model.dto;

public record ChangePasswordRequest(String oldPassword, String newPassword) {}
