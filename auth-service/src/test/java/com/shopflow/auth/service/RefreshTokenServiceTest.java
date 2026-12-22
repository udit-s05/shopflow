package com.shopflow.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.UUID;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import com.shopflow.auth.config.JwtProperties;
import com.shopflow.auth.entity.RefreshToken;
import com.shopflow.auth.exception.InvalidRefreshTokenException;
import com.shopflow.auth.repository.RefreshTokenRepository;
import com.shopflow.auth.util.Sha256;

@ExtendWith(MockitoExtension.class)
class RefreshTokenServiceTest {

    private static final Instant NOW = Instant.parse("2024-01-01T00:00:00Z");
    private static final UUID USER_ID = UUID.randomUUID();
    private static final UUID FAMILY_ID = UUID.randomUUID();
    private static final String RAW_TOKEN = "old-raw-refresh-token";

    @Mock
    private RefreshTokenRepository repository;

    private RefreshTokenService refreshTokenService;

    @BeforeEach
    void setUp() {
        JwtProperties props = new JwtProperties(null, null, "shopflow-auth", "test-key",
                Duration.ofMinutes(15), Duration.ofDays(7));
        refreshTokenService = new RefreshTokenService(repository, props, Clock.fixed(NOW, ZoneOffset.UTC));
    }

    /** Makes the mocked save() behave like the real one: Hibernate gives the entity an id. */
    private void saveAssignsId() {
        when(repository.save(any(RefreshToken.class))).thenAnswer(invocation -> {
            RefreshToken token = invocation.getArgument(0);
            token.setId(UUID.randomUUID());
            return token;
        });
    }

    /** A row as it would already sit in refresh_tokens for RAW_TOKEN. */
    private static RefreshToken storedToken(String rawToken) {
        RefreshToken token = new RefreshToken();
        token.setId(UUID.randomUUID());
        token.setUserId(USER_ID);
        token.setFamilyId(FAMILY_ID);
        token.setTokenHash(Sha256.hex(rawToken));
        token.setExpiresAt(NOW.plus(Duration.ofDays(1)));
        return token;
    }

    // ---------- create ----------

    @Test
    void createStoresOnlyTheHashWithSevenDayExpiry() {
        saveAssignsId();

        String rawToken = refreshTokenService.create(USER_ID, FAMILY_ID);

        ArgumentCaptor<RefreshToken> captor = ArgumentCaptor.forClass(RefreshToken.class);
        verify(repository).save(captor.capture());
        RefreshToken saved = captor.getValue();

        assertThat(rawToken).matches("[A-Za-z0-9_-]{86}");
        assertThat(saved.getTokenHash()).isEqualTo(Sha256.hex(rawToken)).isNotEqualTo(rawToken);
        assertThat(saved.getUserId()).isEqualTo(USER_ID);
        assertThat(saved.getFamilyId()).isEqualTo(FAMILY_ID);
        assertThat(saved.getExpiresAt()).isEqualTo(NOW.plus(Duration.ofDays(7)));
        assertThat(saved.isRevoked()).isFalse();
    }

    @Test
    void eachCreateReturnsADifferentToken() {
        saveAssignsId();

        String first = refreshTokenService.create(USER_ID, FAMILY_ID);
        String second = refreshTokenService.create(USER_ID, FAMILY_ID);

        assertThat(first).isNotEqualTo(second);
    }

    // ---------- rotate ----------

    @Test
    void rotateRevokesTheOldTokenAndIssuesANewOneInTheSameFamily() {
        RefreshToken old = storedToken(RAW_TOKEN);
        when(repository.findByTokenHashForUpdate(Sha256.hex(RAW_TOKEN))).thenReturn(Optional.of(old));
        saveAssignsId();

        RefreshTokenService.Rotation rotation = refreshTokenService.rotate(RAW_TOKEN);

        ArgumentCaptor<RefreshToken> captor = ArgumentCaptor.forClass(RefreshToken.class);
        verify(repository).save(captor.capture());
        RefreshToken next = captor.getValue();

        assertThat(rotation.userId()).isEqualTo(USER_ID);
        assertThat(rotation.newToken()).isNotEqualTo(RAW_TOKEN);
        assertThat(next.getTokenHash()).isEqualTo(Sha256.hex(rotation.newToken()));
        assertThat(next.getFamilyId()).isEqualTo(FAMILY_ID);
        assertThat(old.isRevoked()).isTrue();
        assertThat(old.getReplacedBy()).isEqualTo(next.getId());
        verify(repository, never()).revokeFamily(any(UUID.class));
    }

    @Test
    void oldTokenUsedAgainAfterRotationKillsTheWholeFamily() {
        RefreshToken old = storedToken(RAW_TOKEN);
        when(repository.findByTokenHashForUpdate(Sha256.hex(RAW_TOKEN))).thenReturn(Optional.of(old));
        saveAssignsId();

        refreshTokenService.rotate(RAW_TOKEN);

        assertThatThrownBy(() -> refreshTokenService.rotate(RAW_TOKEN))
                .isInstanceOf(InvalidRefreshTokenException.class);

        verify(repository).revokeFamily(FAMILY_ID);
    }

    @Test
    void unknownTokenIsRejected() {
        when(repository.findByTokenHashForUpdate(Sha256.hex("not-a-real-token"))).thenReturn(Optional.empty());

        assertThatThrownBy(() -> refreshTokenService.rotate("not-a-real-token"))
                .isInstanceOf(InvalidRefreshTokenException.class);

        verify(repository, never()).save(any(RefreshToken.class));
        verify(repository, never()).revokeFamily(any(UUID.class));
    }

    @Test
    void expiredTokenIsRejectedWithoutRevokingTheFamily() {
        RefreshToken expired = storedToken(RAW_TOKEN);
        expired.setExpiresAt(NOW);
        when(repository.findByTokenHashForUpdate(Sha256.hex(RAW_TOKEN))).thenReturn(Optional.of(expired));

        assertThatThrownBy(() -> refreshTokenService.rotate(RAW_TOKEN))
                .isInstanceOf(InvalidRefreshTokenException.class);

        assertThat(expired.isRevoked()).isFalse();
        verify(repository, never()).save(any(RefreshToken.class));
        verify(repository, never()).revokeFamily(any(UUID.class));
    }

    // ---------- revokeAllForUser ----------

    @Test
    void revokeAllForUserRevokesEveryActiveTokenOfThatUser() {
        when(repository.revokeAllForUser(USER_ID)).thenReturn(3);

        assertThat(refreshTokenService.revokeAllForUser(USER_ID)).isEqualTo(3);
    }

    // ---------- revokeSession (logout) ----------

    @Test
    void revokeSessionRevokesTheWholeFamilyOfThatToken() {
        when(repository.findByTokenHash(Sha256.hex(RAW_TOKEN))).thenReturn(Optional.of(storedToken(RAW_TOKEN)));

        refreshTokenService.revokeSession(RAW_TOKEN, USER_ID);

        verify(repository).revokeFamily(FAMILY_ID);
    }

    @Test
    void revokeSessionIgnoresARefreshTokenOfAnotherUser() {
        when(repository.findByTokenHash(Sha256.hex(RAW_TOKEN))).thenReturn(Optional.of(storedToken(RAW_TOKEN)));

        refreshTokenService.revokeSession(RAW_TOKEN, UUID.randomUUID());

        verify(repository, never()).revokeFamily(any(UUID.class));
    }

    @Test
    void revokeSessionIgnoresAnUnknownRefreshToken() {
        when(repository.findByTokenHash(Sha256.hex("not-a-real-token"))).thenReturn(Optional.empty());

        refreshTokenService.revokeSession("not-a-real-token", USER_ID);

        verify(repository, never()).revokeFamily(any(UUID.class));
    }
}
