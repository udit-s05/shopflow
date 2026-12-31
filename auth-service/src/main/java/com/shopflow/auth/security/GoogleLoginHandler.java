package com.shopflow.auth.security;

import java.io.IOException;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.http.MediaType;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerExceptionResolver;

import com.shopflow.auth.dto.GoogleProfile;
import com.shopflow.auth.dto.TokenResponse;
import com.shopflow.auth.exception.GoogleLoginException;
import com.shopflow.auth.service.AuthService;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import lombok.extern.slf4j.Slf4j;
import tools.jackson.databind.json.JsonMapper;

@Slf4j
@Component
public class GoogleLoginHandler implements AuthenticationSuccessHandler, AuthenticationFailureHandler {
    
    private final AuthService authService;
    private final JsonMapper jsonMapper;
    private final HandlerExceptionResolver exceptionResolver;

    public GoogleLoginHandler(AuthService authService, JsonMapper jsonMapper, 
            @Qualifier("handlerExceptionResolver") HandlerExceptionResolver exceptionResolver) {
                this.authService = authService;
                this.jsonMapper = jsonMapper;
                this.exceptionResolver = exceptionResolver;
    }

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
                Authentication authentication) throws IOException {
                    endSession(request);

                TokenResponse tokens;
                try {
                    OidcUser googleUser = (OidcUser) authentication.getPrincipal();
                    tokens = authService.loginWithGoogle(new GoogleProfile(
                        googleUser.getEmail(),
                        Boolean.TRUE.equals(googleUser.getEmailVerified()), googleUser.getFullName()));
                } catch (RuntimeException ex) {
                    exceptionResolver.resolveException(request, response, null, ex);
                    return;
                }

                response.setContentType(MediaType.APPLICATION_JSON_VALUE);
                jsonMapper.writeValue(response.getOutputStream(), tokens);
        }

    @Override
    public void onAuthenticationFailure(HttpServletRequest request, HttpServletResponse response, AuthenticationException exception) {
        log.warn("Google login failed: {}", exception.getMessage());
        endSession(request);
        exceptionResolver.resolveException(request, response, null, new GoogleLoginException("Google login failed"));
    }

    private static void endSession(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        if(session != null) {
            session.invalidate();
        }
    }
}
