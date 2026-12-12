package com.shopflow.auth.controller;

import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import com.shopflow.auth.dto.LoginRequest;
import com.shopflow.auth.dto.MessageResponse;
import com.shopflow.auth.dto.RefreshRequest;
import com.shopflow.auth.dto.RegisterRequest;
import com.shopflow.auth.dto.RegisterResponse;
import com.shopflow.auth.dto.ResetPasswordRequest;
import com.shopflow.auth.dto.EmailRequest;
import com.shopflow.auth.dto.TokenResponse;
import com.shopflow.auth.dto.EmailOtpRequest;
import com.shopflow.auth.service.AuthService;

import jakarta.validation.Valid;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;


@RestController 
@RequestMapping ("/auth")
public class AuthController {
    
    private final AuthService authService;

    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    @PostMapping("/register")
    @ResponseStatus (HttpStatus.CREATED)
    public RegisterResponse register(@Valid @RequestBody RegisterRequest request) {
        return RegisterResponse.from(authService.register(request));
    }
    
    @PostMapping("/verify-email")
    public MessageResponse verifyEmail(@Valid @RequestBody EmailOtpRequest request) {
        authService.verifyEmail(request);
        return new MessageResponse("Email verified successfully. You can now log in.");
    }
    
    @PostMapping("/resend-verification")
    public MessageResponse resendVerification(@Valid @RequestBody EmailRequest request) {
        authService.resendVerification(request.email());
        return new MessageResponse("If the account exists and is not verified, a new code has been sent.");
    }
    
    @PostMapping("/login")
    public TokenResponse login(@Valid @RequestBody LoginRequest request) {
        return authService.login(request);
    }

    @PostMapping("/refresh")
    public TokenResponse refresh(@Valid @RequestBody RefreshRequest request) {
        return authService.refresh(request.refreshToken());
    }
    
    @PostMapping("/otp/request")
    public MessageResponse requestLoginOtp(@Valid@RequestBody EmailRequest request) {
        authService.requestLoginOtp(request.email());
        return new MessageResponse("If the account exists, a login code has been sent.");
    }  
    
    @PostMapping("/otp/verify")
    public TokenResponse loginWithOtp(@Valid @RequestBody EmailOtpRequest request) {
        return authService.loginWithOtp(request);
    }

    @PostMapping("/forgot-password")
    public MessageResponse forgotPassword(@Valid @RequestBody EmailRequest  request) {
        authService.forgotPassword(request.email());
        return new MessageResponse("If the account exists, a password reset code has been sent.");        
    }
    

    @PostMapping("/reset-password")
    public MessageResponse resetPassword(@Valid @RequestBody ResetPasswordRequest request) {
        authService.resetPassword(request);
        return new MessageResponse("Password changed. Please log in with your new password.");
    }
}
