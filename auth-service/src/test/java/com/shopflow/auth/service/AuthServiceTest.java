package com.shopflow.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.password.PasswordEncoder;

import com.shopflow.auth.dto.RegisterRequest;
import com.shopflow.auth.entity.Role;
import com.shopflow.auth.entity.User;
import com.shopflow.auth.entity.UserStatus;
import com.shopflow.auth.exception.EmailAlreadyExistsException;
import com.shopflow.auth.repository.UserRepository;
import com.shopflow.common.event.OtpPurpose;

@ExtendWith (MockitoExtension.class)
class AuthServiceTest {
    
    @Mock 
    private UserRepository userRepository;

    @Mock 
    private PasswordEncoder passwordEncoder;

    @Mock 
    private OtpService otpService;

    @InjectMocks 
    private AuthService authService;

    @Test 
    void registerSavesPendingUserWithHashedPasswordAndSendsOtp() {
        RegisterRequest request = new RegisterRequest("Alice@example.com", "secret123", "Alice");
        when(userRepository.existsByEmail("alice@example.com")).thenReturn(false);
        when(passwordEncoder.encode("secret123")).thenReturn("hashed-password");
        when(userRepository.saveAndFlush(any(User.class))).thenAnswer(invocation -> invocation.getArgument(0));

        User saved = authService.register(request);

        assertThat(saved.getEmail()).isEqualTo("alice@example.com");
        assertThat(saved.getFullName()).isEqualTo("Alice");
        assertThat(saved.getPasswordHash()).isEqualTo("hashed-password");
        assertThat(saved.getStatus()).isEqualTo(UserStatus.PENDING_VERIFICATION);
        assertThat(saved.getRole()).isEqualTo(Role.USER);
        verify(otpService).sendOtp("alice@example.com", OtpPurpose.VERIFY_EMAIL);
    }

    @Test 
    void registerWithExistingEmailThrowsAndSavesNothing() {
        RegisterRequest request = new RegisterRequest("alice@example.com", "secret123", "Alice");
        when(userRepository.existsByEmail("alice@example.com")).thenReturn(true);

        assertThatThrownBy(() -> authService.register(request))
                .isInstanceOf(EmailAlreadyExistsException.class);

                verify(passwordEncoder, never()).encode(anyString());
                verify(userRepository, never()).saveAndFlush(any(User.class));
                verify(otpService, never()).sendOtp(anyString(), any(OtpPurpose.class));
    }
}
