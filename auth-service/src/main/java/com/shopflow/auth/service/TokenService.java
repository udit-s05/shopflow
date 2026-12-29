package com.shopflow.auth.service;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.stereotype.Service;

import com.shopflow.auth.config.JwtProperties;
import com.shopflow.auth.dto.TokenResponse;
import com.shopflow.auth.entity.User;

@Service
public class TokenService {
    private final JwtEncoder jwtEncoder;
    private final JwtProperties props;
    private final Clock clock;
    private final RefreshTokenService refreshTokenService;

    public TokenService(JwtEncoder jwtEncoder, JwtProperties props, Clock clock, RefreshTokenService refreshTokenService) {
        this.jwtEncoder = jwtEncoder;
        this.props = props;
        this.clock = clock;
        this.refreshTokenService = refreshTokenService;
    }

    public String issueAccessToken(User user) {
        Instant now = clock.instant();

        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer(props.issuer())
                .subject(user.getId().toString())
                .id(UUID.randomUUID().toString())
                .issuedAt(now)
                .expiresAt(now.plus(props.accessTokenTtl()))
                .claim("email", user.getEmail())
                .claim("roles", List.of(user.getRole().name()))
                .build();

        JwsHeader header = JwsHeader.with(SignatureAlgorithm.RS256)
                .keyId(props.keyId())
                .build();

        return jwtEncoder.encode(JwtEncoderParameters.from(header, claims)).getTokenValue();
    }

    public TokenResponse issueTokens(User user) {
        String refreshToken = refreshTokenService.create(user.getId(), UUID.randomUUID());
        return withRefreshToken(user, refreshToken);
    }

    public TokenResponse withRefreshToken(User user, String refreshToken) {
        return new TokenResponse(issueAccessToken(user), refreshToken, "Bearer", props.accessTokenTtl().toSeconds());
    }
}
