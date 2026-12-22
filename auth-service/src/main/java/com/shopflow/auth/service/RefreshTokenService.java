package com.shopflow.auth.service;

import java.security.SecureRandom;
import java.time.Clock;
import java.util.UUID;

import org.springframework.stereotype.Service;

import com.shopflow.auth.config.JwtProperties;
import com.shopflow.auth.entity.RefreshToken;
import com.shopflow.auth.exception.InvalidRefreshTokenException;
import com.shopflow.auth.repository.RefreshTokenRepository;
import com.shopflow.auth.util.Sha256;

import lombok.extern.slf4j.Slf4j;

@Slf4j 
@Service 
public class RefreshTokenService {
    
    private static final int TOKEN_BYTES = 64;

    private final RefreshTokenRepository repository;
    private final JwtProperties props;
    private final Clock clock;
    private final SecureRandom secureRandom = new SecureRandom();

    public RefreshTokenService(RefreshTokenRepository repository, JwtProperties props, Clock clock) {
        this.repository = repository;
        this.props = props;
        this.clock = clock;
    }

    public String create(UUID userId, UUID familyId) {
        return store(userId, familyId).rawToken();
    }

    public Rotation rotate(String rawToken) {
        RefreshToken current = repository.findByTokenHashForUpdate(Sha256.hex(rawToken))
                .orElseThrow(InvalidRefreshTokenException::new);

        if(current.isRevoked()) {
            log.warn("Refresh token reuse detected: user={}, family={} - revoking the whole family",
                    current.getUserId(), current.getFamilyId());
            repository.revokeFamily(current.getFamilyId());
            throw new InvalidRefreshTokenException();
        }

        if(!current.getExpiresAt().isAfter(clock.instant())) {
            throw new InvalidRefreshTokenException();
        }

        StoredToken next = store(current.getUserId(), current.getFamilyId());
        current.setRevoked(true);
        current.setReplacedBy(next.id());

        return new Rotation(current.getUserId(), next.rawToken());
    }

    public void revokeSession(String rawToken, UUID userId) {
        repository.findByTokenHash(Sha256.hex(rawToken)).filter(token -> token.getUserId().equals(userId))
                .ifPresent(token -> repository.revokeFamily(token.getFamilyId()));
    }

    private StoredToken store(UUID userId, UUID familyId) {
        byte[] bytes = new byte[TOKEN_BYTES];
        secureRandom.nextBytes(bytes);
        String rawToken = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);

        RefreshToken token = new RefreshToken();
        token.setUserId(userId);
        token.setFamilyId(familyId);
        token.setTokenHash(Sha256.hex(rawToken));
        token.setExpiresAt(clock.instant().plus(props.refreshTokenTtl()));

        RefreshToken saved = repository.save(token);
        return new StoredToken(saved.getId(), rawToken);
    }

    public record Rotation(UUID userId, String newToken) {

    }

    private record StoredToken(UUID id, String rawToken) {

    }

    public int revokeAllForUser(UUID userId) {
        return repository.revokeAllForUser(userId);
    }
}
