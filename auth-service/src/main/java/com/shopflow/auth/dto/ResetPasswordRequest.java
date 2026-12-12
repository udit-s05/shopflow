package com.shopflow.auth.dto;

import com.shopflow.auth.validation.StrongPassword;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;

public record ResetPasswordRequest(

    @NotBlank
    @Email
    String email,

    @NotBlank
    @Pattern(regexp = "^\\d{6}$", message = "OTP must be a 6-digit number")
    String otp,

    @StrongPassword
    String newPassword) {
    
}
