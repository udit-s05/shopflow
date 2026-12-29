package com.shopflow.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.UUID;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import org.springframework.security.oauth2.jwt.Jwt;

import com.shopflow.auth.config.JwtProperties;

@ExtendWith(MockitoExtension.class)
class TokenRevocationServiceTest {

    private static final Instant NOW = Instant.parse("2026-12-22T10:00:00Z");
    private static final UUID USER_ID = UUID.randomUUID();
    private static final String JTI = "access-jti";
    private static final String DENYLIST_KEY = "denylist:" + JTI;
    private static final String VALID_AFTER_KEY = "user:tokens-valid-after:" + USER_ID;

    @Mock
    private StringRedisTemplate redis;

    @Mock
    private ValueOperations<String, String> valueOps;

    private TokenRevocationService service;

    @BeforeEach
    void setUp() {
        JwtProperties props = new JwtProperties(null, null, "shopflow-auth", "test-key",
                Duration.ofMinutes(15), Duration.ofDays(7));
        service = new TokenRevocationService(redis, props, Clock.fixed(NOW, ZoneOffset.UTC));
    }

    private static Jwt accessToken(Instant issuedAt) {
        return Jwt.withTokenValue("access-token")
                .header("alg", "RS256")
                .subject(USER_ID.toString())
                .jti(JTI)
                .issuedAt(issuedAt)
                .expiresAt(issuedAt.plus(Duration.ofMinutes(15)))
                .build();
    }

    // ---------- revokeAccessToken (logout) ----------

    @Test
    void revokeAccessTokenDenylistsItOnlyForItsRemainingLifetime() {
        when(redis.opsForValue()).thenReturn(valueOps);

        service.revokeAccessToken(JTI, NOW.plus(Duration.ofMinutes(10)));

        verify(valueOps).set(DENYLIST_KEY, "1", Duration.ofMinutes(10));
    }

    @Test
    void alreadyExpiredTokenIsNotStored() {
        service.revokeAccessToken(JTI, NOW);
        service.revokeAccessToken(JTI, NOW.minus(Duration.ofMinutes(1)));

        verifyNoInteractions(redis);
    }

    // ---------- revokeAllAccessTokens (logout-all, password change) ----------

    @Test
    void revokeAllAccessTokensStoresNowForOneAccessTokenLifetime() {
        when(redis.opsForValue()).thenReturn(valueOps);

        service.revokeAllAccessTokens(USER_ID);

        verify(valueOps).set(VALID_AFTER_KEY, Long.toString(NOW.getEpochSecond()), Duration.ofMinutes(15));
    }

    // ---------- isRevoked (the filter's check) ----------

    @Test
    void denylistedTokenIsRevoked() {
        when(redis.hasKey(DENYLIST_KEY)).thenReturn(true);

        assertThat(service.isRevoked(accessToken(NOW.minus(Duration.ofMinutes(1))))).isTrue();
    }

    @Test
    void tokenIssuedBeforeLogoutAllIsRevoked() {
        when(redis.hasKey(DENYLIST_KEY)).thenReturn(false);
        when(redis.opsForValue()).thenReturn(valueOps);
        when(valueOps.get(VALID_AFTER_KEY)).thenReturn(Long.toString(NOW.getEpochSecond()));

        assertThat(service.isRevoked(accessToken(NOW.minus(Duration.ofMinutes(5))))).isTrue();
    }

    @Test
    void tokenIssuedAfterLogoutAllIsAccepted() {
        when(redis.hasKey(DENYLIST_KEY)).thenReturn(false);
        when(redis.opsForValue()).thenReturn(valueOps);
        when(valueOps.get(VALID_AFTER_KEY)).thenReturn(Long.toString(NOW.minus(Duration.ofMinutes(5)).getEpochSecond()));

        assertThat(service.isRevoked(accessToken(NOW))).isFalse();
    }

    /** iat has whole-second precision, so a login in the same second as logout-all must still work. */
    @Test
    void tokenIssuedInTheSameSecondAsLogoutAllIsAccepted() {
        when(redis.hasKey(DENYLIST_KEY)).thenReturn(false);
        when(redis.opsForValue()).thenReturn(valueOps);
        when(valueOps.get(VALID_AFTER_KEY)).thenReturn(Long.toString(NOW.getEpochSecond()));

        assertThat(service.isRevoked(accessToken(NOW))).isFalse();
    }

    @Test
    void tokenWithNoRevocationIsAccepted() {
        when(redis.hasKey(DENYLIST_KEY)).thenReturn(false);
        when(redis.opsForValue()).thenReturn(valueOps);
        when(valueOps.get(VALID_AFTER_KEY)).thenReturn(null);

        assertThat(service.isRevoked(accessToken(NOW))).isFalse();
    }
}
