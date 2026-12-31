package com.shopflow.auth.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.web.servlet.HandlerExceptionResolver;

import com.shopflow.auth.dto.GoogleProfile;
import com.shopflow.auth.dto.TokenResponse;
import com.shopflow.auth.exception.AccountNotActiveException;
import com.shopflow.auth.exception.GoogleLoginException;
import com.shopflow.auth.service.AuthService;

import tools.jackson.databind.json.JsonMapper;

@ExtendWith(MockitoExtension.class)
class GoogleLoginHandlerTest {

    private static final String EMAIL = "alice@example.com";
    private static final TokenResponse TOKENS = new TokenResponse("access", "refresh", "Bearer", 900);

    @Mock
    private AuthService authService;

    @Mock
    private HandlerExceptionResolver exceptionResolver;

    private final JsonMapper jsonMapper = JsonMapper.builder().build();

    private GoogleLoginHandler handler;
    private MockHttpSession session;
    private MockHttpServletRequest request;
    private MockHttpServletResponse response;

    @BeforeEach
    void setUp() {
        handler = new GoogleLoginHandler(authService, jsonMapper, exceptionResolver);
        session = new MockHttpSession();
        request = new MockHttpServletRequest("GET", "/login/oauth2/code/google");
        request.setSession(session);
        response = new MockHttpServletResponse();
    }

    /** What Spring Security hands over after it has checked Google's ID token. */
    private static Authentication googleUser(OidcIdToken.Builder idToken) {
        return new TestingAuthenticationToken(new DefaultOidcUser(List.of(), idToken.build()), null);
    }

    private static OidcIdToken.Builder idToken() {
        return OidcIdToken.withTokenValue("id-token")
                .subject("google-id")
                .claim("email", EMAIL)
                .claim("name", "Alice");
    }

    @Test
    void successWritesOurTokensAsJsonAndEndsTheSession() throws Exception {
        when(authService.loginWithGoogle(new GoogleProfile(EMAIL, true, "Alice"))).thenReturn(TOKENS);

        handler.onAuthenticationSuccess(request, response, googleUser(idToken().claim("email_verified", true)));

        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getContentType()).startsWith(MediaType.APPLICATION_JSON_VALUE);
        assertThat(jsonMapper.readValue(response.getContentAsString(), TokenResponse.class)).isEqualTo(TOKENS);
        assertThat(session.isInvalid()).isTrue();
        verifyNoInteractions(exceptionResolver);
    }

    @Test
    void missingEmailVerifiedClaimCountsAsNotVerified() throws Exception {
        handler.onAuthenticationSuccess(request, response, googleUser(idToken()));

        verify(authService).loginWithGoogle(new GoogleProfile(EMAIL, false, "Alice"));
    }

    @Test
    void loginRefusedByAuthServiceGoesToTheExceptionResolverWithoutTokens() throws Exception {
        AccountNotActiveException refused = new AccountNotActiveException("Account disabled");
        when(authService.loginWithGoogle(any(GoogleProfile.class))).thenThrow(refused);

        handler.onAuthenticationSuccess(request, response, googleUser(idToken().claim("email_verified", true)));

        verify(exceptionResolver).resolveException(eq(request), eq(response), isNull(), eq(refused));
        assertThat(response.getContentAsString()).isEmpty();
        assertThat(session.isInvalid()).isTrue();
    }

    @Test
    void failureReportsAGoogleLoginExceptionAndEndsTheSession() {
        handler.onAuthenticationFailure(request, response, new BadCredentialsException("details from Google"));

        verify(exceptionResolver).resolveException(eq(request), eq(response), isNull(), any(GoogleLoginException.class));
        assertThat(session.isInvalid()).isTrue();
        verifyNoInteractions(authService);
    }
}
