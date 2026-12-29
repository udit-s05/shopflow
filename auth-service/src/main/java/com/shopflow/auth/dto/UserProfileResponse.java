package com.shopflow.auth.dto;

import java.time.Instant;
import java.util.UUID;

import com.shopflow.auth.entity.Role;
import com.shopflow.auth.entity.User;
import com.shopflow.auth.entity.UserStatus;

public record UserProfileResponse(UUID id, String email, String fullName, Role role, UserStatus status, Instant createdAt) {
    public static UserProfileResponse from(User user) {
        return new UserProfileResponse(user.getId(), user.getEmail(), user.getFullName(), user.getRole(), user.getStatus(), user.getCreatedAt());
    }    
}
