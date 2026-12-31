package com.shopflow.auth.service;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;

import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.shopflow.auth.dto.LoginRequest;
import com.shopflow.auth.dto.RegisterRequest;
import com.shopflow.auth.dto.ResetPasswordRequest;
import com.shopflow.auth.dto.TokenResponse;
import com.shopflow.auth.dto.ChangePasswordRequest;
import com.shopflow.auth.dto.EmailOtpRequest;
import com.shopflow.auth.dto.GoogleProfile;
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

@Service
public class AuthService {

    static final int MAX_FAILED_ATTEMPTS = 5;
    static final Duration LOCK_DURATION = Duration.ofMinutes(15);

    private static final String DUMMY_HASH = "$2a$12$lqIwab5fMjom7czxZzPIa.PMfvc3mrzDHZHTHBVTqERb45pKP0vzO";

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final OtpService otpService;
    private final TokenService tokenService;
    private final RefreshTokenService refreshTokenService;
    private final Clock clock;
    private final ApplicationEventPublisher eventPublisher;
    private final TokenRevocationService tokenRevocationService;

    public AuthService(UserRepository userRepository, PasswordEncoder passwordEncoder, OtpService otpService, TokenService tokenService, RefreshTokenService refreshTokenService, Clock clock, ApplicationEventPublisher eventPublisher, TokenRevocationService tokenRevocationService) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.otpService = otpService;
        this.tokenService = tokenService;
        this.refreshTokenService = refreshTokenService;
        this.clock = clock;
        this.eventPublisher = eventPublisher;
        this.tokenRevocationService = tokenRevocationService;
    }

    @Transactional
    public User register(RegisterRequest request) {
        String email = normalizeEmail(request.email());
        if (userRepository.existsByEmail(email)) {
            throw new EmailAlreadyExistsException(email);
        }

        User user = new User();
        user.setEmail(email);
        user.setFullName(request.fullName().trim());
        user.setPasswordHash(passwordEncoder.encode(request.password()));

        try {
            user = userRepository.saveAndFlush(user);
        } catch (DataIntegrityViolationException ex) {
            throw new EmailAlreadyExistsException(email);
        }

        otpService.sendOtp(email, OtpPurpose.VERIFY_EMAIL);
        return user;
    }

    @Transactional
    public void verifyEmail(EmailOtpRequest request) {
        String email = normalizeEmail(request.email());

        otpService.verifyOtp(email, OtpPurpose.VERIFY_EMAIL, request.otp());

        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new InvalidOtpException("OTP expired or not requested"));

        if(user.getStatus() == UserStatus.PENDING_VERIFICATION) {
            user.setStatus(UserStatus.ACTIVE);
        }
    }

    public void resendVerification(String rawEmail) {
        sendOtpIfStatus(rawEmail, UserStatus.PENDING_VERIFICATION, OtpPurpose.VERIFY_EMAIL);
    }

    @Transactional (noRollbackFor = InvalidCredentialsException.class)
    public TokenResponse login(LoginRequest request) {
        String email = normalizeEmail(request.email());

        Optional<User> found = userRepository.findByEmail(email);
        if(found.isEmpty()) {
            passwordEncoder.matches(request.password(), DUMMY_HASH);
            throw new InvalidCredentialsException();
        }

        User user = found.get();
        Instant now = clock.instant();

        if(user.getLockedUntil() != null && user.getLockedUntil().isAfter(now)) {
            throw new AccountLockedException();
        }

        if(user.getPasswordHash() == null || !passwordEncoder.matches(request.password(), user.getPasswordHash())) {
            recordFailedLogin(user, now);
            throw new InvalidCredentialsException();
        }

        if(user.getStatus() != UserStatus.ACTIVE) {
            throw new AccountNotActiveException(user.getStatus() == UserStatus.PENDING_VERIFICATION
                    ? "Email not verified" : "Account disabled");
        }

        user.setFailedLoginAttempts(0);
        user.setLockedUntil(null);
        return tokenService.issueTokens(user);
    }

    @Transactional (noRollbackFor = InvalidRefreshTokenException.class) 
    public TokenResponse refresh(String rawRefreshToken) {
        RefreshTokenService.Rotation rotation = refreshTokenService.rotate(rawRefreshToken);

        User user = userRepository.findById(rotation.userId())
                  .filter(found -> found.getStatus() == UserStatus.ACTIVE)
                  .orElseThrow(InvalidRefreshTokenException::new);

        return tokenService.withRefreshToken(user, rotation.newToken());
    } 

    public void requestLoginOtp(String rawEmail) {
        sendOtpIfStatus(rawEmail, UserStatus.ACTIVE, OtpPurpose.LOGIN);
    }

    @Transactional
    public TokenResponse loginWithOtp(EmailOtpRequest request) {
        String email = normalizeEmail(request.email());

        otpService.verifyOtp(email, OtpPurpose.LOGIN, request.otp());

        User user = findActiveUser(email);
        return tokenService.issueTokens(user);
    }

    public void forgotPassword(String rawEmail) {
        sendOtpIfStatus(rawEmail, UserStatus.ACTIVE, OtpPurpose.RESET_PASSWORD);
    }

    @Transactional
    public void resetPassword(ResetPasswordRequest request) {
        String email = normalizeEmail(request.email());

        otpService.verifyOtp(email, OtpPurpose.RESET_PASSWORD, request.otp());

        User user = findActiveUser(email);
        applyNewPassword(user, request.newPassword());
    }

    private void sendOtpIfStatus(String rawEmail, UserStatus requiredStatus, OtpPurpose purpose) {
        String email = normalizeEmail(rawEmail);
        boolean matches = userRepository.findByEmail(email)
                .filter(user -> user.getStatus() == requiredStatus)
                .isPresent();
        if(matches) {
            otpService.sendOtp(email, purpose);
        } else {
            otpService.checkRequestLimit(email);
        }
    }

    private User findActiveUser(String email) {
        return userRepository.findByEmail(email)
                .filter(user -> user.getStatus() == UserStatus.ACTIVE)
                .orElseThrow(() -> new InvalidOtpException("OTP expired or not requested"));
    }

    private void recordFailedLogin(User user, Instant now) {
        int attempts = user.getFailedLoginAttempts() + 1;
        if(attempts >= MAX_FAILED_ATTEMPTS) {
            user.setLockedUntil(now.plus(LOCK_DURATION));
            user.setFailedLoginAttempts(0);
        }
        else {
            user.setFailedLoginAttempts(attempts);
        }
    }

    private User saveGoogleUser(User user) {
        try {
            return userRepository.saveAndFlush(user);
        } catch (DataIntegrityViolationException ex) {
            throw new GoogleLoginException("Google login failed, please try again");
        }
    }

    private static String googleFullName(GoogleProfile profile, String email) {
        String name = profile.fullName() == null || profile.fullName().isBlank() ? email.substring(0, email.indexOf('@')) : profile.fullName().trim();
        return name.length() > 100 ? name.substring(0, 100) : name;
    }
    
    private static String normalizeEmail(String email) {
        return email.trim().toLowerCase(Locale.ROOT);
    }

    @Transactional
    public void logout(Jwt accessToken, String rawRefreshToken) {
        UUID userId = UUID.fromString(accessToken.getSubject());
        tokenRevocationService.revokeAccessToken(accessToken.getId(), accessToken.getExpiresAt());
        refreshTokenService.revokeSession(rawRefreshToken, userId);
    }

    @Transactional
    public void logoutAll(UUID userId) {
        refreshTokenService.revokeAllForUser(userId);
        tokenRevocationService.revokeAllAccessTokens(userId);
    }

    @Transactional
    public void changePassword(UUID userId, ChangePasswordRequest request) {
        User user = userRepository.findById(userId).filter(found -> found.getStatus() == UserStatus.ACTIVE)
                                                    .orElseThrow(InvalidCredentialsException::new);

        if(user.getPasswordHash() == null || !passwordEncoder.matches(request.currentPassword(), user.getPasswordHash())) {
            throw new IncorrectPasswordException();
        }
        
        applyNewPassword(user, request.newPassword());
    }

    @Transactional(readOnly = true)
    public User getProfile(UUID userId) {
        return userRepository.findById(userId).orElseThrow(InvalidCredentialsException::new);
    }

    private void applyNewPassword(User user, String newPassword) {
        user.setPasswordHash(passwordEncoder.encode(newPassword));
        user.setFailedLoginAttempts(0);
        user.setLockedUntil(null);

        refreshTokenService.revokeAllForUser(user.getId());
        tokenRevocationService.revokeAllAccessTokens(user.getId());

        eventPublisher.publishEvent(PasswordChangedEvent.of(user.getId(), user.getEmail()));
    }

    @Transactional
    public TokenResponse loginWithGoogle(GoogleProfile profile) {
        if(profile.email() == null || !profile.emailVerified()) {
            throw new GoogleLoginException("Google account email is not verified");
        }

        String email = normalizeEmail(profile.email());
        User user = userRepository.findByEmail(email).orElseGet(() -> {
            User created = new User();
            created.setEmail(email);
            return created;
        });

        if(user.getStatus() == UserStatus.DISABLED) {
            throw new AccountNotActiveException("Account disabled");
        }

        if(user.getStatus() == UserStatus.PENDING_VERIFICATION) {
            user.setPasswordHash(null);
            user.setFullName(googleFullName(profile, email));
            user.setStatus(UserStatus.ACTIVE);
            user = saveGoogleUser(user);
        }
        return tokenService.issueTokens(user);
    }
}
