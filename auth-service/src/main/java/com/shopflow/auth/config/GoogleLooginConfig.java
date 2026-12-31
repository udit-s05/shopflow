package com.shopflow.auth.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizedClientRepository;
import org.springframework.security.web.SecurityFilterChain;

import com.shopflow.auth.security.GoogleLoginHandler;

@Configuration
public class GoogleLooginConfig {

    @Bean
    @Order(1)
    public SecurityFilterChain googleLoginFilterChain(HttpSecurity http, GoogleLoginHandler handler) throws Exception {
        http.securityMatcher("/oauth2/authorization/**", "/login/oauth2/code/**")
            .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
            .oauth2Login(oauth2 -> oauth2
                .authorizedClientRepository(new HttpSessionOAuth2AuthorizedClientRepository())
                .successHandler(handler)
                .failureHandler(handler));
        return http.build();
    }
    
}
