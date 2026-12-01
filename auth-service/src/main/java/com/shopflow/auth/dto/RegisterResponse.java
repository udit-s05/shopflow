package com.shopflow.auth.dto;

import java.util.UUID;

import com.shopflow.auth.entity.User;
import com.shopflow.auth.entity.UserStatus;

public record RegisterResponse(UUID id, String email, UserStatus status, String message) {
    
    public static RegisterResponse from(User user) {
        return new RegisterResponse(user.getId(), user.getEmail(), user.getStatus(),
         "Registration Successful. Check your email for the verification code.");
    }
}
