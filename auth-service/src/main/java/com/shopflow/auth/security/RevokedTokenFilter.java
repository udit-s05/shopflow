package com.shopflow.auth.security;

import java.io.IOException;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.server.resource.InvalidBearerTokenException;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.oauth2.server.resource.web.BearerTokenAuthenticationEntryPoint;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.web.filter.OncePerRequestFilter;

import com.shopflow.auth.service.TokenRevocationService;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

public class RevokedTokenFilter extends OncePerRequestFilter{

    private final TokenRevocationService revocationService;
    private final AuthenticationEntryPoint 
        entryPoint = new BearerTokenAuthenticationEntryPoint();

    public RevokedTokenFilter(TokenRevocationService revocationService) {
        this.revocationService = revocationService;
    }
    
    @Override
    protected void doFilterInternal(
        HttpServletRequest request,
        HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
                Authentication authentication = SecurityContextHolder.getContext()
                .getAuthentication();

            if(authentication instanceof
                JwtAuthenticationToken jwtAuth && revocationService.isRevoked(jwtAuth.getToken())) {
                    SecurityContextHolder.clearContext();
                    entryPoint.commence(request, response, new InvalidBearerTokenException("Token has been revoked"));
                    return;
                }

            filterChain.doFilter(request, response);
        }
}
