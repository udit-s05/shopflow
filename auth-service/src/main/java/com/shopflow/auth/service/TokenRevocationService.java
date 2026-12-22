package com.shopflow.auth.service;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Service;

import com.shopflow.auth.config.JwtProperties;
import com.shopflow.common.security.TokenRevocation;

@Service
public class TokenRevocationService {
    
    private final StringRedisTemplate redis;
    private final JwtProperties props;
    private final Clock clock;

    public TokenRevocationService(
        StringRedisTemplate redis, JwtProperties props, Clock clock) {
            this.redis = redis;
            this.props = props;
            this.clock = clock;
        }

    public void revokeAccessToken(String jti, Instant expiresAt) {
        Duration remaining = Duration.between(clock.instant(), expiresAt);
        if(!remaining.isPositive()) {
            return;
        }
        redis.opsForValue().set(TokenRevocation.denylist(jti), "1", remaining);
    }

    public void revokeAllAccessTokens(UUID userId) {
        String now = Long.toString(clock.instant().getEpochSecond());
        redis.opsForValue().set(TokenRevocation.tokensValidAfter(userId.toString()),
        now, props.accessTokenTtl());
    }

    public boolean isRevoked(Jwt jwt) {
        if (Boolean.TRUE.equals(redis.hasKey(TokenRevocation.denylist(jwt.getId())))) {
            return true;
        }
        String validAfter = redis.opsForValue().get(TokenRevocation.tokensValidAfter(jwt.getSubject()));
        return validAfter != null
                && jwt.getIssuedAt().getEpochSecond() < Long.parseLong(validAfter);
    }
}
