package com.shopflow.common.event;

import java.time.Instant;
import java.util.UUID;

public record PasswordChangedEvent(UUID eventId, UUID userId, String email, Instant occurredAt) {
    
        public static PasswordChangedEvent of(UUID userId, String email) {
            return new PasswordChangedEvent(UUID.randomUUID(), userId, email, Instant.now());
        }
}
