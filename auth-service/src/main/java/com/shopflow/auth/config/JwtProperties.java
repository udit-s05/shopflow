package com.shopflow.auth.config;

import java.time.Duration;
import org.springframework.core.io.Resource;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties (prefix = "jwt")
public record JwtProperties(
    Resource privateKeyLocation,
    Resource publicKeyLocation,
    String issuer,
    String keyId,
    Duration accessTokenTtl,
    Duration refreshTokenTtl
) {}