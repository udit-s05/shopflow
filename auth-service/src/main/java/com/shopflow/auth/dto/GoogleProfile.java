package com.shopflow.auth.dto;

public record GoogleProfile(String email, boolean emailVerified, String fullName) {
}
