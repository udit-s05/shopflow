package com.shopflow.auth.dto;

import com.shopflow.auth.validation.StrongPassword;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record RegisterRequest( 
    
    @NotBlank 
    @Email 
    @Size (max = 255)
    String email,

    @StrongPassword
        String password,

        @NotBlank 
        @Size (max = 100)
        String fullName) {
}
