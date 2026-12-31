package com.shopflow.auth.controller;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import com.shopflow.auth.config.SecurityConfig;
import com.shopflow.auth.dto.EmailOtpRequest;
import com.shopflow.auth.dto.LoginRequest;
import com.shopflow.auth.dto.RegisterRequest;
import com.shopflow.auth.dto.ResetPasswordRequest;
import com.shopflow.auth.dto.TokenResponse;
import com.shopflow.auth.entity.User;
import com.shopflow.auth.exception.AccountLockedException;
import com.shopflow.auth.exception.AccountNotActiveException;
import com.shopflow.auth.exception.EmailAlreadyExistsException;
import com.shopflow.auth.exception.InvalidCredentialsException;
import com.shopflow.auth.exception.InvalidOtpException;
import com.shopflow.auth.exception.InvalidRefreshTokenException;
import com.shopflow.auth.exception.TooManyRequestsException;
import com.shopflow.auth.service.AuthService;
import com.shopflow.auth.service.TokenRevocationService;

/**
 * The public endpoints: JSON in, validation, JSON out, and the status code for each exception.
 * No request here sends a token, so these tests also prove that SecurityConfig leaves the endpoints open.
 * Endpoints that need a token are in AuthControllerSecurityTest.
 */
@WebMvcTest(AuthController.class)
@Import(SecurityConfig.class)
class AuthControllerTest {

    private static final String EMAIL = "alice@example.com";
    private static final TokenResponse TOKENS = new TokenResponse("access-token", "refresh-token", "Bearer", 900);

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private AuthService authService;

    @MockitoBean
    private TokenRevocationService revocationService;

    @MockitoBean
    private JwtDecoder jwtDecoder;

    private ResultActions postJson(String path, String json) throws Exception {
        return mockMvc.perform(post(path).contentType(MediaType.APPLICATION_JSON).content(json));
    }

    // ---------- /auth/register ----------

    @Test
    void registerReturns201WithoutThePassword() throws Exception {
        User user = new User();
        user.setId(UUID.randomUUID());
        user.setEmail(EMAIL);
        user.setPasswordHash("hashed-password");
        when(authService.register(new RegisterRequest(EMAIL, "secret123", "Alice"))).thenReturn(user);

        postJson("/auth/register", "{\"email\":\"alice@example.com\",\"password\":\"secret123\",\"fullName\":\"Alice\"}")
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.id").value(user.getId().toString()))
                .andExpect(jsonPath("$.email").value(EMAIL))
                .andExpect(jsonPath("$.status").value("PENDING_VERIFICATION"))
                .andExpect(jsonPath("$.password").doesNotExist())
                .andExpect(jsonPath("$.passwordHash").doesNotExist());
    }

    @Test
    void registerWithBadFieldsIs400AndNamesEachField() throws Exception {
        postJson("/auth/register", "{\"email\":\"not-an-email\",\"password\":\"abc\",\"fullName\":\" \"}")
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("Validation failed"))
                .andExpect(jsonPath("$.fieldErrors.email").exists())
                .andExpect(jsonPath("$.fieldErrors.password").exists())
                .andExpect(jsonPath("$.fieldErrors.fullName").exists());

        verifyNoInteractions(authService);
    }

    @Test
    void registerWithBrokenJsonIs400() throws Exception {
        postJson("/auth/register", "{\"email\":")
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("Malformed JSON request"));

        verifyNoInteractions(authService);
    }

    @Test
    void registerWithATakenEmailIs409() throws Exception {
        when(authService.register(any(RegisterRequest.class))).thenThrow(new EmailAlreadyExistsException(EMAIL));

        postJson("/auth/register", "{\"email\":\"alice@example.com\",\"password\":\"secret123\",\"fullName\":\"Alice\"}")
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.path").value("/auth/register"));
    }

    // ---------- /auth/verify-email, /auth/resend-verification ----------

    @Test
    void verifyEmailPassesTheCodeToTheService() throws Exception {
        postJson("/auth/verify-email", "{\"email\":\"alice@example.com\",\"otp\":\"123456\"}")
                .andExpect(status().isOk());

        verify(authService).verifyEmail(new EmailOtpRequest(EMAIL, "123456"));
    }

    @Test
    void verifyEmailWithAWrongCodeIs400() throws Exception {
        doThrow(new InvalidOtpException("Invalid OTP")).when(authService).verifyEmail(any(EmailOtpRequest.class));

        postJson("/auth/verify-email", "{\"email\":\"alice@example.com\",\"otp\":\"000000\"}")
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("Invalid OTP"));
    }

    @Test
    void verifyEmailWithACodeThatIsNotSixDigitsNeverReachesTheService() throws Exception {
        postJson("/auth/verify-email", "{\"email\":\"alice@example.com\",\"otp\":\"12ab\"}")
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fieldErrors.otp").value("OTP must be a 6-digit number"));

        verifyNoInteractions(authService);
    }

    @Test
    void resendVerificationPassesTheEmailToTheService() throws Exception {
        postJson("/auth/resend-verification", "{\"email\":\"alice@example.com\"}")
                .andExpect(status().isOk());

        verify(authService).resendVerification(EMAIL);
    }

    // ---------- /auth/login ----------

    @Test
    void loginReturnsBothTokens() throws Exception {
        when(authService.login(new LoginRequest(EMAIL, "secret123"))).thenReturn(TOKENS);

        login().andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").value("access-token"))
                .andExpect(jsonPath("$.refreshToken").value("refresh-token"))
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.expiresIn").value(900));
    }

    @Test
    void loginWithWrongCredentialsIs401() throws Exception {
        when(authService.login(any(LoginRequest.class))).thenThrow(new InvalidCredentialsException());

        login().andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Invalid credentials"));
    }

    @Test
    void loginToAnUnverifiedAccountIs403() throws Exception {
        when(authService.login(any(LoginRequest.class))).thenThrow(new AccountNotActiveException("Email not verified"));

        login().andExpect(status().isForbidden())
                .andExpect(jsonPath("$.message").value("Email not verified"));
    }

    @Test
    void loginToALockedAccountIs423() throws Exception {
        when(authService.login(any(LoginRequest.class))).thenThrow(new AccountLockedException());

        login().andExpect(status().isLocked());
    }

    private ResultActions login() throws Exception {
        return postJson("/auth/login", "{\"email\":\"alice@example.com\",\"password\":\"secret123\"}");
    }

    // ---------- /auth/refresh ----------

    @Test
    void refreshReturnsANewPair() throws Exception {
        when(authService.refresh("old-refresh")).thenReturn(TOKENS);

        postJson("/auth/refresh", "{\"refreshToken\":\"old-refresh\"}")
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").value("access-token"))
                .andExpect(jsonPath("$.refreshToken").value("refresh-token"));
    }

    @Test
    void refreshWithAnInvalidTokenIs401() throws Exception {
        when(authService.refresh("old-refresh")).thenThrow(new InvalidRefreshTokenException());

        postJson("/auth/refresh", "{\"refreshToken\":\"old-refresh\"}")
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Invalid refresh token"));
    }

    // ---------- /auth/otp/request, /auth/otp/verify ----------

    @Test
    void requestLoginOtpPassesTheEmailToTheService() throws Exception {
        postJson("/auth/otp/request", "{\"email\":\"alice@example.com\"}")
                .andExpect(status().isOk());

        verify(authService).requestLoginOtp(EMAIL);
    }

    @Test
    void tooManyOtpRequestsIs429() throws Exception {
        doThrow(new TooManyRequestsException("OTP limit reached, try again later")).when(authService).requestLoginOtp(EMAIL);

        postJson("/auth/otp/request", "{\"email\":\"alice@example.com\"}")
                .andExpect(status().isTooManyRequests())
                .andExpect(jsonPath("$.message").value("OTP limit reached, try again later"));
    }

    @Test
    void loginWithOtpReturnsBothTokens() throws Exception {
        when(authService.loginWithOtp(new EmailOtpRequest(EMAIL, "123456"))).thenReturn(TOKENS);

        postJson("/auth/otp/verify", "{\"email\":\"alice@example.com\",\"otp\":\"123456\"}")
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").value("access-token"))
                .andExpect(jsonPath("$.refreshToken").value("refresh-token"));
    }

    // ---------- /auth/forgot-password, /auth/reset-password ----------

    @Test
    void forgotPasswordPassesTheEmailToTheService() throws Exception {
        postJson("/auth/forgot-password", "{\"email\":\"alice@example.com\"}")
                .andExpect(status().isOk());

        verify(authService).forgotPassword(EMAIL);
    }

    @Test
    void resetPasswordPassesTheCodeAndNewPasswordToTheService() throws Exception {
        postJson("/auth/reset-password", "{\"email\":\"alice@example.com\",\"otp\":\"123456\",\"newPassword\":\"newSecret1\"}")
                .andExpect(status().isOk());

        verify(authService).resetPassword(new ResetPasswordRequest(EMAIL, "123456", "newSecret1"));
    }

    @Test
    void resetPasswordWithAWeakPasswordNeverReachesTheService() throws Exception {
        postJson("/auth/reset-password", "{\"email\":\"alice@example.com\",\"otp\":\"123456\",\"newPassword\":\"abc\"}")
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fieldErrors.newPassword").exists());

        verifyNoInteractions(authService);
    }
}
