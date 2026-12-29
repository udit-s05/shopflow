package com.shopflow.auth.controller;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import com.shopflow.auth.config.SecurityConfig;
import com.shopflow.auth.dto.ChangePasswordRequest;
import com.shopflow.auth.entity.User;
import com.shopflow.auth.entity.UserStatus;
import com.shopflow.auth.service.AuthService;
import com.shopflow.auth.service.TokenRevocationService;

/**
 * Runs requests through the real SecurityConfig filter chain: bearer-token check, then RevokedTokenFilter,
 * then AuthController. The signature check is faked by a mocked JwtDecoder; TokenService has its own tests for that.
 */
@WebMvcTest(AuthController.class)
@Import(SecurityConfig.class)
class AuthControllerSecurityTest {

    private static final UUID USER_ID = UUID.randomUUID();
    private static final String BEARER = "Bearer access-token";

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private AuthService authService;

    @MockitoBean
    private TokenRevocationService revocationService;

    @MockitoBean
    private JwtDecoder jwtDecoder;

    private Jwt jwt;

    @BeforeEach
    void setUp() {
        Instant now = Instant.now();
        jwt = Jwt.withTokenValue("access-token")
                .header("alg", "RS256")
                .subject(USER_ID.toString())
                .jti("access-jti")
                .issuedAt(now)
                .expiresAt(now.plus(Duration.ofMinutes(15)))
                .build();
        when(jwtDecoder.decode("access-token")).thenReturn(jwt);
    }

    // ---------- /auth/me ----------

    @Test
    void meWithoutATokenIs401() throws Exception {
        mockMvc.perform(get("/auth/me"))
                .andExpect(status().isUnauthorized());

        verifyNoInteractions(authService);
    }

    @Test
    void meWithAValidTokenReturnsTheProfileOfTheTokenSubject() throws Exception {
        User user = new User();
        user.setId(USER_ID);
        user.setEmail("alice@example.com");
        user.setFullName("Alice");
        user.setStatus(UserStatus.ACTIVE);
        when(authService.getProfile(USER_ID)).thenReturn(user);

        mockMvc.perform(get("/auth/me").header("Authorization", BEARER))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(USER_ID.toString()))
                .andExpect(jsonPath("$.email").value("alice@example.com"))
                .andExpect(jsonPath("$.status").value("ACTIVE"))
                .andExpect(jsonPath("$.passwordHash").doesNotExist());
    }

    /** The plan's Day 13 "done when": a logged-out access token is rejected. */
    @Test
    void loggedOutAccessTokenIsRejected() throws Exception {
        when(revocationService.isRevoked(jwt)).thenReturn(true);

        mockMvc.perform(get("/auth/me").header("Authorization", BEARER))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string("WWW-Authenticate", containsString("invalid_token")));

        verifyNoInteractions(authService);
    }

    // ---------- /auth/logout, /auth/logout-all ----------

    @Test
    void logoutPassesTheAccessTokenAndRefreshTokenToTheService() throws Exception {
        mockMvc.perform(post("/auth/logout").header("Authorization", BEARER)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"refresh-token\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("Logged out."));

        // The controller gets a Jwt subclass (JwtAuthenticatedPrincipal), so compare contents, not equals().
        ArgumentCaptor<Jwt> passed = ArgumentCaptor.forClass(Jwt.class);
        verify(authService).logout(passed.capture(), eq("refresh-token"));
        assertThat(passed.getValue().getId()).isEqualTo("access-jti");
        assertThat(passed.getValue().getSubject()).isEqualTo(USER_ID.toString());
    }

    @Test
    void logoutWithoutATokenIs401() throws Exception {
        mockMvc.perform(post("/auth/logout")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"refresh-token\"}"))
                .andExpect(status().isUnauthorized());

        verifyNoInteractions(authService);
    }

    @Test
    void logoutAllUsesTheUserIdFromTheToken() throws Exception {
        mockMvc.perform(post("/auth/logout-all").header("Authorization", BEARER))
                .andExpect(status().isOk());

        verify(authService).logoutAll(USER_ID);
    }

    // ---------- /auth/change-password ----------

    @Test
    void changePasswordUsesTheUserIdFromTheToken() throws Exception {
        mockMvc.perform(post("/auth/change-password").header("Authorization", BEARER)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"currentPassword\":\"secret123\",\"newPassword\":\"newSecret1\"}"))
                .andExpect(status().isOk());

        verify(authService).changePassword(USER_ID, new ChangePasswordRequest("secret123", "newSecret1"));
    }

    @Test
    void changePasswordWithAWeakNewPasswordIs400() throws Exception {
        mockMvc.perform(post("/auth/change-password").header("Authorization", BEARER)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"currentPassword\":\"secret123\",\"newPassword\":\"abc\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fieldErrors.newPassword").exists());

        verify(authService, never()).changePassword(any(UUID.class), any(ChangePasswordRequest.class));
    }
}
