package com.shopflow.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Duration;
import java.util.UUID;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtValidationException;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.shopflow.auth.config.JwtProperties;
import com.shopflow.auth.dto.TokenResponse;
import com.shopflow.auth.entity.User;

class TokenServiceTest {

    private static final String ISSUER = "shopflow-auth";
    private static final String KEY_ID = "test-key";

    private JwtProperties props;
    private JwtEncoder encoder;
    private JwtDecoder decoder;
    private RefreshTokenService refreshTokenService;
    private TokenService tokenService;
    private User user;

    @BeforeEach
    void setUp() throws Exception {
        RSAKey rsaKey = new RSAKeyGenerator(2048).keyID(KEY_ID).generate();

        props = new JwtProperties(null, null, ISSUER, KEY_ID, Duration.ofMinutes(15), Duration.ofDays(7));
        encoder = new NimbusJwtEncoder(new ImmutableJWKSet<>(new JWKSet(rsaKey)));

        NimbusJwtDecoder nimbusDecoder = NimbusJwtDecoder.withPublicKey(rsaKey.toRSAPublicKey()).build();
        nimbusDecoder.setJwtValidator(JwtValidators.createDefaultWithIssuer(ISSUER));
        decoder = nimbusDecoder;

        refreshTokenService = mock(RefreshTokenService.class);
        tokenService = new TokenService(encoder, props, Clock.systemUTC(), refreshTokenService);

        user = new User();
        user.setId(UUID.randomUUID());
        user.setEmail("alice@example.com");
    }

    @Test
    void accessTokenContainsExpectedClaims() {
        Jwt jwt = decoder.decode(tokenService.issueAccessToken(user));

        assertThat(jwt.getSubject()).isEqualTo(user.getId().toString());
        assertThat(jwt.getClaimAsString("email")).isEqualTo("alice@example.com");
        assertThat(jwt.getClaimAsStringList("roles")).containsExactly("USER");
        assertThat(jwt.getClaimAsString("iss")).isEqualTo(ISSUER);
        assertThat(jwt.getId()).isNotBlank();
        assertThat(Duration.between(jwt.getIssuedAt(), jwt.getExpiresAt())).isEqualTo(Duration.ofMinutes(15));
        assertThat(jwt.getHeaders()).containsEntry("kid", KEY_ID);
    }

    @Test
    void eachTokenGetsAUniqueJti() {
        Jwt first = decoder.decode(tokenService.issueAccessToken(user));
        Jwt second = decoder.decode(tokenService.issueAccessToken(user));

        assertThat(first.getId()).isNotEqualTo(second.getId());
    }

    @Test
    void expiredTokenFailsDecode() {
        Clock oneHourAgo = Clock.offset(Clock.systemUTC(), Duration.ofHours(-1));
        TokenService pastTokenService = new TokenService(encoder, props, oneHourAgo, mock(RefreshTokenService.class));

        String token = pastTokenService.issueAccessToken(user);

        assertThatThrownBy(() -> decoder.decode(token))
                .isInstanceOf(JwtValidationException.class)
                .hasMessageContaining("expired");
    }

    @Test
    void tokenSignedWithAnotherKeyIsRejected() throws Exception {
        RSAKey attackerKey = new RSAKeyGenerator(2048).keyID(KEY_ID).generate();
        JwtDecoder attackerDecoder = NimbusJwtDecoder.withPublicKey(attackerKey.toRSAPublicKey()).build();

        String token = tokenService.issueAccessToken(user);

        assertThatThrownBy(() -> attackerDecoder.decode(token))
                .isInstanceOf(BadJwtException.class);
    }

    @Test
    void issueTokensReturnsAnAccessTokenAndANewRefreshToken() {
        when(refreshTokenService.create(eq(user.getId()), any(UUID.class))).thenReturn("refresh-token");

        TokenResponse tokens = tokenService.issueTokens(user);

        assertThat(decoder.decode(tokens.accessToken()).getSubject()).isEqualTo(user.getId().toString());
        assertThat(tokens.refreshToken()).isEqualTo("refresh-token");
        assertThat(tokens.tokenType()).isEqualTo("Bearer");
        assertThat(tokens.expiresIn()).isEqualTo(900);
    }

    /** Each login is its own family, so logging out on one device leaves the others logged in. */
    @Test
    void everyLoginStartsItsOwnRefreshTokenFamily() {
        tokenService.issueTokens(user);
        tokenService.issueTokens(user);

        ArgumentCaptor<UUID> family = ArgumentCaptor.forClass(UUID.class);
        verify(refreshTokenService, times(2)).create(eq(user.getId()), family.capture());
        assertThat(family.getAllValues()).doesNotHaveDuplicates();
    }

    @Test
    void withRefreshTokenKeepsTheGivenTokenAndCreatesNoOther() {
        TokenResponse tokens = tokenService.withRefreshToken(user, "rotated-token");

        assertThat(tokens.refreshToken()).isEqualTo("rotated-token");
        assertThat(decoder.decode(tokens.accessToken()).getSubject()).isEqualTo(user.getId().toString());
        verifyNoInteractions(refreshTokenService);
    }
}
