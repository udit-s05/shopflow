package com.shopflow.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.UUID;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jwt.Jwt;

import com.shopflow.auth.dto.ChangePasswordRequest;
import com.shopflow.auth.dto.GoogleProfile;
import com.shopflow.auth.dto.LoginRequest;
import com.shopflow.auth.dto.RegisterRequest;
import com.shopflow.auth.dto.ResetPasswordRequest;
import com.shopflow.auth.dto.TokenResponse;
import com.shopflow.auth.dto.EmailOtpRequest;
import com.shopflow.auth.entity.Role;
import com.shopflow.auth.entity.User;
import com.shopflow.auth.entity.UserStatus;
import com.shopflow.auth.exception.AccountLockedException;
import com.shopflow.auth.exception.AccountNotActiveException;
import com.shopflow.auth.exception.EmailAlreadyExistsException;
import com.shopflow.auth.exception.GoogleLoginException;
import com.shopflow.auth.exception.IncorrectPasswordException;
import com.shopflow.auth.exception.InvalidCredentialsException;
import com.shopflow.auth.exception.InvalidOtpException;
import com.shopflow.auth.exception.InvalidRefreshTokenException;
import com.shopflow.auth.repository.UserRepository;
import com.shopflow.common.event.OtpPurpose;
import com.shopflow.common.event.PasswordChangedEvent;

@ExtendWith (MockitoExtension.class)
class AuthServiceTest {

    private static final Instant NOW = Instant.parse("2026-12-03T10:00:00Z");
    private static final String EMAIL = "alice@example.com";
    private static final String HASH = "hashed-password";

    @Mock
    private UserRepository userRepository;

    @Mock
    private PasswordEncoder passwordEncoder;

    @Mock
    private OtpService otpService;

    @Mock
    private TokenService tokenService;

    @Mock
    private RefreshTokenService refreshTokenService;

    @Mock
    private ApplicationEventPublisher eventPublisher;

    @Mock
    private TokenRevocationService tokenRevocationService;

    private AuthService authService;

    @BeforeEach
    void setUp() {
        Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
        authService = new AuthService(userRepository, passwordEncoder, otpService, tokenService, refreshTokenService, clock, eventPublisher, tokenRevocationService);
    }

    private static User user(UserStatus status) {
        User user = new User();
        user.setEmail(EMAIL);
        user.setFullName("Alice");
        user.setPasswordHash(HASH);
        user.setStatus(status);
        return user;
    }

    // ---------- register ----------

    @Test
    void registerSavesPendingUserWithHashedPasswordAndSendsOtp() {
        RegisterRequest request = new RegisterRequest("Alice@example.com", "secret123", "Alice");
        when(userRepository.existsByEmail(EMAIL)).thenReturn(false);
        when(passwordEncoder.encode("secret123")).thenReturn(HASH);
        when(userRepository.saveAndFlush(any(User.class))).thenAnswer(invocation -> invocation.getArgument(0));

        User saved = authService.register(request);

        assertThat(saved.getEmail()).isEqualTo(EMAIL);
        assertThat(saved.getFullName()).isEqualTo("Alice");
        assertThat(saved.getPasswordHash()).isEqualTo(HASH);
        assertThat(saved.getStatus()).isEqualTo(UserStatus.PENDING_VERIFICATION);
        assertThat(saved.getRole()).isEqualTo(Role.USER);
        verify(otpService).sendOtp(EMAIL, OtpPurpose.VERIFY_EMAIL);
    }

    @Test
    void registerWithExistingEmailThrowsAndSavesNothing() {
        RegisterRequest request = new RegisterRequest(EMAIL, "secret123", "Alice");
        when(userRepository.existsByEmail(EMAIL)).thenReturn(true);

        assertThatThrownBy(() -> authService.register(request))
                .isInstanceOf(EmailAlreadyExistsException.class);

        verify(passwordEncoder, never()).encode(anyString());
        verify(userRepository, never()).saveAndFlush(any(User.class));
        verify(otpService, never()).sendOtp(anyString(), any(OtpPurpose.class));
    }

    // ---------- verifyEmail ----------

    @Test
    void verifyEmailActivatesPendingUser() {
        User user = user(UserStatus.PENDING_VERIFICATION);
        when(userRepository.findByEmail(EMAIL)).thenReturn(Optional.of(user));

        authService.verifyEmail(new EmailOtpRequest("Alice@Example.com", "123456"));

        verify(otpService).verifyOtp(EMAIL, OtpPurpose.VERIFY_EMAIL, "123456");
        assertThat(user.getStatus()).isEqualTo(UserStatus.ACTIVE);
    }

    @Test
    void verifyEmailWithWrongOtpNeverLoadsTheUser() {
        doThrow(new InvalidOtpException("Invalid OTP"))
                .when(otpService).verifyOtp(EMAIL, OtpPurpose.VERIFY_EMAIL, "000000");

        assertThatThrownBy(() -> authService.verifyEmail(new EmailOtpRequest(EMAIL, "000000")))
                .isInstanceOf(InvalidOtpException.class);

        verify(userRepository, never()).findByEmail(anyString());
    }

    // ---------- resendVerification ----------

    @Test
    void resendVerificationSendsNewCodeToPendingUser() {
        when(userRepository.findByEmail(EMAIL)).thenReturn(Optional.of(user(UserStatus.PENDING_VERIFICATION)));

        authService.resendVerification(" Alice@Example.com ");

        verify(otpService).sendOtp(EMAIL, OtpPurpose.VERIFY_EMAIL);
    }

    @Test
    void resendVerificationDoesNothingForActiveOrUnknownEmail() {
        when(userRepository.findByEmail(EMAIL)).thenReturn(Optional.of(user(UserStatus.ACTIVE)));
        when(userRepository.findByEmail("nobody@example.com")).thenReturn(Optional.empty());

        authService.resendVerification(EMAIL);
        authService.resendVerification("nobody@example.com");

        verify(otpService, never()).sendOtp(anyString(), any(OtpPurpose.class));
    }

    // ---------- login ----------

    @Test
    void loginWithCorrectPasswordReturnsTokensAndClearsFailures() {
        User user = user(UserStatus.ACTIVE);
        user.setFailedLoginAttempts(3);
        TokenResponse tokens = new TokenResponse("access-token", "refresh-token", "Bearer", 900);
        when(userRepository.findByEmail(EMAIL)).thenReturn(Optional.of(user));
        when(passwordEncoder.matches("secret123", HASH)).thenReturn(true);
        when(tokenService.issueTokens(user)).thenReturn(tokens);

        TokenResponse result = authService.login(new LoginRequest("Alice@Example.com", "secret123"));

        assertThat(result).isEqualTo(tokens);
        assertThat(user.getFailedLoginAttempts()).isZero();
        assertThat(user.getLockedUntil()).isNull();
    }

    @Test
    void loginWithUnknownEmailStillChecksAPasswordAndThrows() {
        when(userRepository.findByEmail(EMAIL)).thenReturn(Optional.empty());

        assertThatThrownBy(() -> authService.login(new LoginRequest(EMAIL, "secret123")))
                .isInstanceOf(InvalidCredentialsException.class);

        verify(passwordEncoder).matches(eq("secret123"), anyString());
        verify(tokenService, never()).issueTokens(any(User.class));
    }

    @Test
    void loginWithWrongPasswordCountsTheFailure() {
        User user = user(UserStatus.ACTIVE);
        when(userRepository.findByEmail(EMAIL)).thenReturn(Optional.of(user));
        when(passwordEncoder.matches("wrong-pass1", HASH)).thenReturn(false);

        assertThatThrownBy(() -> authService.login(new LoginRequest(EMAIL, "wrong-pass1")))
                .isInstanceOf(InvalidCredentialsException.class);

        assertThat(user.getFailedLoginAttempts()).isEqualTo(1);
        assertThat(user.getLockedUntil()).isNull();
        verify(tokenService, never()).issueTokens(any(User.class));
    }

    @Test
    void fifthWrongPasswordLocksAccountFor15Minutes() {
        User user = user(UserStatus.ACTIVE);
        user.setFailedLoginAttempts(4);
        when(userRepository.findByEmail(EMAIL)).thenReturn(Optional.of(user));
        when(passwordEncoder.matches("wrong-pass1", HASH)).thenReturn(false);

        assertThatThrownBy(() -> authService.login(new LoginRequest(EMAIL, "wrong-pass1")))
                .isInstanceOf(InvalidCredentialsException.class);

        assertThat(user.getLockedUntil()).isEqualTo(NOW.plus(Duration.ofMinutes(15)));
        assertThat(user.getFailedLoginAttempts()).isZero();
    }

    @Test
    void lockedAccountIsRejectedWithoutCheckingThePassword() {
        User user = user(UserStatus.ACTIVE);
        user.setLockedUntil(NOW.plus(Duration.ofMinutes(5)));
        when(userRepository.findByEmail(EMAIL)).thenReturn(Optional.of(user));

        assertThatThrownBy(() -> authService.login(new LoginRequest(EMAIL, "secret123")))
                .isInstanceOf(AccountLockedException.class);

        verify(passwordEncoder, never()).matches(anyString(), anyString());
    }

    @Test
    void expiredLockAllowsLoginAgain() {
        User user = user(UserStatus.ACTIVE);
        user.setLockedUntil(NOW.minus(Duration.ofMinutes(1)));
        TokenResponse tokens = new TokenResponse("access-token", "refresh-token", "Bearer", 900);
        when(userRepository.findByEmail(EMAIL)).thenReturn(Optional.of(user));
        when(passwordEncoder.matches("secret123", HASH)).thenReturn(true);
        when(tokenService.issueTokens(user)).thenReturn(tokens);

        assertThat(authService.login(new LoginRequest(EMAIL, "secret123"))).isEqualTo(tokens);
        assertThat(user.getLockedUntil()).isNull();
    }

    @Test
    void unverifiedUserWithCorrectPasswordIsToldToVerify() {
        User user = user(UserStatus.PENDING_VERIFICATION);
        when(userRepository.findByEmail(EMAIL)).thenReturn(Optional.of(user));
        when(passwordEncoder.matches("secret123", HASH)).thenReturn(true);

        assertThatThrownBy(() -> authService.login(new LoginRequest(EMAIL, "secret123")))
                .isInstanceOf(AccountNotActiveException.class)
                .hasMessage("Email not verified");

        verify(tokenService, never()).issueTokens(any(User.class));
    }

    // ---------- refresh ----------

    @Test
    void refreshReturnsANewPairForAnActiveUser() {
        UUID userId = UUID.randomUUID();
        User user = user(UserStatus.ACTIVE);
        TokenResponse tokens = new TokenResponse("access-token", "new-refresh", "Bearer", 900);
        when(refreshTokenService.rotate("old-refresh")).thenReturn(new RefreshTokenService.Rotation(userId, "new-refresh"));
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));
        when(tokenService.withRefreshToken(user, "new-refresh")).thenReturn(tokens);

        assertThat(authService.refresh("old-refresh")).isEqualTo(tokens);
    }

    @Test
    void refreshForADisabledUserIsRejected() {
        UUID userId = UUID.randomUUID();
        when(refreshTokenService.rotate("old-refresh")).thenReturn(new RefreshTokenService.Rotation(userId, "new-refresh"));
        when(userRepository.findById(userId)).thenReturn(Optional.of(user(UserStatus.DISABLED)));

        assertThatThrownBy(() -> authService.refresh("old-refresh"))
                .isInstanceOf(InvalidRefreshTokenException.class);

        verify(tokenService, never()).withRefreshToken(any(User.class), anyString());
    }

    // ---------- OTP login ----------

    @Test
    void requestLoginOtpSendsCodeToActiveUser() {
        when(userRepository.findByEmail(EMAIL)).thenReturn(Optional.of(user(UserStatus.ACTIVE)));

        authService.requestLoginOtp(" Alice@Example.com ");

        verify(otpService).sendOtp(EMAIL, OtpPurpose.LOGIN);
    }

    @Test
    void requestLoginOtpIgnoresUnknownOrUnverifiedEmail() {
        when(userRepository.findByEmail(EMAIL)).thenReturn(Optional.of(user(UserStatus.PENDING_VERIFICATION)));
        when(userRepository.findByEmail("nobody@example.com")).thenReturn(Optional.empty());

        authService.requestLoginOtp(EMAIL);
        authService.requestLoginOtp("nobody@example.com");

        verify(otpService, never()).sendOtp(anyString(), any(OtpPurpose.class));
    }

    @Test
    void loginWithOtpReturnsTokensForActiveUser() {
        User user = user(UserStatus.ACTIVE);
        TokenResponse tokens = new TokenResponse("access-token", "refresh-token", "Bearer", 900);
        when(userRepository.findByEmail(EMAIL)).thenReturn(Optional.of(user));
        when(tokenService.issueTokens(user)).thenReturn(tokens);

        assertThat(authService.loginWithOtp(new EmailOtpRequest("Alice@Example.com", "123456"))).isEqualTo(tokens);
        verify(otpService).verifyOtp(EMAIL, OtpPurpose.LOGIN, "123456");
    }

    @Test
    void loginWithWrongOtpNeverIssuesTokens() {
        doThrow(new InvalidOtpException("Invalid OTP"))
                .when(otpService).verifyOtp(EMAIL, OtpPurpose.LOGIN, "000000");

        assertThatThrownBy(() -> authService.loginWithOtp(new EmailOtpRequest(EMAIL, "000000")))
                .isInstanceOf(InvalidOtpException.class);

        verify(userRepository, never()).findByEmail(anyString());
        verify(tokenService, never()).issueTokens(any(User.class));
    }

    // ---------- Google login ----------

    @Test
    void googleLoginWithoutAVerifiedEmailIsRejectedBeforeAnyLookup() {
        assertThatThrownBy(() -> authService.loginWithGoogle(new GoogleProfile(EMAIL, false, "Alice")))
                .isInstanceOf(GoogleLoginException.class);
        assertThatThrownBy(() -> authService.loginWithGoogle(new GoogleProfile(null, true, "Alice")))
                .isInstanceOf(GoogleLoginException.class);

        verifyNoInteractions(userRepository, tokenService);
    }

    @Test
    void googleLoginWithANewEmailCreatesAnActiveUserWithoutAPassword() {
        TokenResponse tokens = new TokenResponse("access", "refresh", "Bearer", 900);
        when(userRepository.findByEmail(EMAIL)).thenReturn(Optional.empty());
        when(userRepository.saveAndFlush(any(User.class))).thenAnswer(invocation -> invocation.getArgument(0));
        when(tokenService.issueTokens(any(User.class))).thenReturn(tokens);

        TokenResponse result = authService.loginWithGoogle(new GoogleProfile("Alice@Example.com", true, " Alice "));

        assertThat(result).isEqualTo(tokens);
        User saved = savedUser();
        assertThat(saved.getEmail()).isEqualTo(EMAIL);
        assertThat(saved.getFullName()).isEqualTo("Alice");
        assertThat(saved.getPasswordHash()).isNull();
        assertThat(saved.getStatus()).isEqualTo(UserStatus.ACTIVE);
        assertThat(saved.getRole()).isEqualTo(Role.USER);
        verify(tokenService).issueTokens(saved);
    }

    @Test
    void googleLoginForAnActiveUserKeepsTheAccountAsItIs() {
        User user = user(UserStatus.ACTIVE);
        TokenResponse tokens = new TokenResponse("access", "refresh", "Bearer", 900);
        when(userRepository.findByEmail(EMAIL)).thenReturn(Optional.of(user));
        when(tokenService.issueTokens(user)).thenReturn(tokens);

        TokenResponse result = authService.loginWithGoogle(new GoogleProfile(EMAIL, true, "Google Name"));

        assertThat(result).isEqualTo(tokens);
        assertThat(user.getPasswordHash()).isEqualTo(HASH);
        assertThat(user.getFullName()).isEqualTo("Alice");
        verify(userRepository, never()).saveAndFlush(any(User.class));
    }

    /** Whoever registered this email never proved they own it, so their password must stop working. */
    @Test
    void googleLoginActivatesAPendingUserAndClearsTheOldPassword() {
        User user = user(UserStatus.PENDING_VERIFICATION);
        TokenResponse tokens = new TokenResponse("access", "refresh", "Bearer", 900);
        when(userRepository.findByEmail(EMAIL)).thenReturn(Optional.of(user));
        when(userRepository.saveAndFlush(user)).thenReturn(user);
        when(tokenService.issueTokens(user)).thenReturn(tokens);

        TokenResponse result = authService.loginWithGoogle(new GoogleProfile(EMAIL, true, "Google Name"));

        assertThat(result).isEqualTo(tokens);
        assertThat(user.getStatus()).isEqualTo(UserStatus.ACTIVE);
        assertThat(user.getPasswordHash()).isNull();
        assertThat(user.getFullName()).isEqualTo("Google Name");
    }

    @Test
    void googleLoginForADisabledUserIsRejected() {
        User user = user(UserStatus.DISABLED);
        when(userRepository.findByEmail(EMAIL)).thenReturn(Optional.of(user));

        assertThatThrownBy(() -> authService.loginWithGoogle(new GoogleProfile(EMAIL, true, "Alice")))
                .isInstanceOf(AccountNotActiveException.class)
                .hasMessage("Account disabled");

        assertThat(user.getStatus()).isEqualTo(UserStatus.DISABLED);
        verify(userRepository, never()).saveAndFlush(any(User.class));
        verifyNoInteractions(tokenService);
    }

    @Test
    void googleLoginThatLosesARaceForTheSameEmailIsRejected() {
        when(userRepository.findByEmail(EMAIL)).thenReturn(Optional.empty());
        when(userRepository.saveAndFlush(any(User.class))).thenThrow(new DataIntegrityViolationException("duplicate email"));

        assertThatThrownBy(() -> authService.loginWithGoogle(new GoogleProfile(EMAIL, true, "Alice")))
                .isInstanceOf(GoogleLoginException.class);

        verifyNoInteractions(tokenService);
    }

    @Test
    void googleLoginWithoutANameUsesTheStartOfTheEmail() {
        when(userRepository.findByEmail(EMAIL)).thenReturn(Optional.empty());
        when(userRepository.saveAndFlush(any(User.class))).thenAnswer(invocation -> invocation.getArgument(0));

        authService.loginWithGoogle(new GoogleProfile(EMAIL, true, "  "));

        assertThat(savedUser().getFullName()).isEqualTo("alice");
    }

    @Test
    void googleLoginCutsALongNameToTheColumnSize() {
        when(userRepository.findByEmail(EMAIL)).thenReturn(Optional.empty());
        when(userRepository.saveAndFlush(any(User.class))).thenAnswer(invocation -> invocation.getArgument(0));

        authService.loginWithGoogle(new GoogleProfile(EMAIL, true, "a".repeat(150)));

        assertThat(savedUser().getFullName()).isEqualTo("a".repeat(100));
    }

    private User savedUser() {
        ArgumentCaptor<User> saved = ArgumentCaptor.forClass(User.class);
        verify(userRepository).saveAndFlush(saved.capture());
        return saved.getValue();
    }

    // ---------- forgot / reset password ----------

    @Test
    void forgotPasswordSendsResetCodeToActiveUser() {
        when(userRepository.findByEmail(EMAIL)).thenReturn(Optional.of(user(UserStatus.ACTIVE)));

        authService.forgotPassword(EMAIL);

        verify(otpService).sendOtp(EMAIL, OtpPurpose.RESET_PASSWORD);
    }

    @Test
    void resetPasswordChangesHashClearsLockoutRevokesTokensAndPublishesEvent() {
        UUID userId = UUID.randomUUID();
        User user = user(UserStatus.ACTIVE);
        user.setId(userId);
        user.setFailedLoginAttempts(3);
        user.setLockedUntil(NOW.plus(Duration.ofMinutes(10)));
        when(userRepository.findByEmail(EMAIL)).thenReturn(Optional.of(user));
        when(passwordEncoder.encode("newSecret1")).thenReturn("new-hash");

        authService.resetPassword(new ResetPasswordRequest("Alice@Example.com", "123456", "newSecret1"));

        verify(otpService).verifyOtp(EMAIL, OtpPurpose.RESET_PASSWORD, "123456");
        assertThat(user.getPasswordHash()).isEqualTo("new-hash");
        assertThat(user.getFailedLoginAttempts()).isZero();
        assertThat(user.getLockedUntil()).isNull();
        verify(refreshTokenService).revokeAllForUser(userId);
        verify(tokenRevocationService).revokeAllAccessTokens(userId);

        ArgumentCaptor<PasswordChangedEvent> event = ArgumentCaptor.forClass(PasswordChangedEvent.class);
        verify(eventPublisher).publishEvent(event.capture());
        assertThat(event.getValue().userId()).isEqualTo(userId);
        assertThat(event.getValue().email()).isEqualTo(EMAIL);
    }

    @Test
    void resetPasswordWithWrongOtpChangesNothing() {
        doThrow(new InvalidOtpException("Invalid OTP"))
                .when(otpService).verifyOtp(EMAIL, OtpPurpose.RESET_PASSWORD, "000000");

        assertThatThrownBy(() -> authService.resetPassword(new ResetPasswordRequest(EMAIL, "000000", "newSecret1")))
                .isInstanceOf(InvalidOtpException.class);

        verify(passwordEncoder, never()).encode(anyString());
        verifyNoInteractions(refreshTokenService, tokenRevocationService, eventPublisher);
    }

    // ---------- logout ----------

    @Test
    void logoutDenylistsTheAccessTokenAndRevokesOnlyThatSession() {
        UUID userId = UUID.randomUUID();
        Instant expiresAt = NOW.plus(Duration.ofMinutes(10));
        Jwt accessToken = Jwt.withTokenValue("access-token")
                .header("alg", "RS256")
                .subject(userId.toString())
                .jti("access-jti")
                .issuedAt(NOW.minus(Duration.ofMinutes(5)))
                .expiresAt(expiresAt)
                .build();

        authService.logout(accessToken, "refresh-token");

        verify(tokenRevocationService).revokeAccessToken("access-jti", expiresAt);
        verify(refreshTokenService).revokeSession("refresh-token", userId);
        verify(refreshTokenService, never()).revokeAllForUser(any(UUID.class));
        verify(tokenRevocationService, never()).revokeAllAccessTokens(any(UUID.class));
    }

    @Test
    void logoutAllRevokesEveryRefreshTokenAndEveryAccessToken() {
        UUID userId = UUID.randomUUID();

        authService.logoutAll(userId);

        verify(refreshTokenService).revokeAllForUser(userId);
        verify(tokenRevocationService).revokeAllAccessTokens(userId);
    }

    // ---------- change password ----------

    @Test
    void changePasswordWithCorrectCurrentPasswordAppliesTheNewOneEverywhere() {
        UUID userId = UUID.randomUUID();
        User user = user(UserStatus.ACTIVE);
        user.setId(userId);
        user.setFailedLoginAttempts(2);
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));
        when(passwordEncoder.matches("secret123", HASH)).thenReturn(true);
        when(passwordEncoder.encode("newSecret1")).thenReturn("new-hash");

        authService.changePassword(userId, new ChangePasswordRequest("secret123", "newSecret1"));

        assertThat(user.getPasswordHash()).isEqualTo("new-hash");
        assertThat(user.getFailedLoginAttempts()).isZero();
        verify(refreshTokenService).revokeAllForUser(userId);
        verify(tokenRevocationService).revokeAllAccessTokens(userId);
        verify(eventPublisher).publishEvent(any(PasswordChangedEvent.class));
    }

    @Test
    void changePasswordWithWrongCurrentPasswordChangesNothing() {
        UUID userId = UUID.randomUUID();
        User user = user(UserStatus.ACTIVE);
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));
        when(passwordEncoder.matches("wrong-pass1", HASH)).thenReturn(false);

        assertThatThrownBy(() -> authService.changePassword(userId, new ChangePasswordRequest("wrong-pass1", "newSecret1")))
                .isInstanceOf(IncorrectPasswordException.class);

        assertThat(user.getPasswordHash()).isEqualTo(HASH);
        verify(passwordEncoder, never()).encode(anyString());
        verifyNoInteractions(refreshTokenService, tokenRevocationService, eventPublisher);
    }

    @Test
    void changePasswordForADisabledUserIsRejectedWithoutCheckingThePassword() {
        UUID userId = UUID.randomUUID();
        when(userRepository.findById(userId)).thenReturn(Optional.of(user(UserStatus.DISABLED)));

        assertThatThrownBy(() -> authService.changePassword(userId, new ChangePasswordRequest("secret123", "newSecret1")))
                .isInstanceOf(InvalidCredentialsException.class);

        verify(passwordEncoder, never()).matches(anyString(), anyString());
        verify(passwordEncoder, never()).encode(anyString());
    }

    // ---------- me ----------

    @Test
    void getProfileReturnsTheUserFromTheTokenSubject() {
        UUID userId = UUID.randomUUID();
        User user = user(UserStatus.ACTIVE);
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));

        assertThat(authService.getProfile(userId)).isSameAs(user);
    }

    @Test
    void getProfileForADeletedUserIsRejected() {
        UUID userId = UUID.randomUUID();
        when(userRepository.findById(userId)).thenReturn(Optional.empty());

        assertThatThrownBy(() -> authService.getProfile(userId))
                .isInstanceOf(InvalidCredentialsException.class);
    }
}
