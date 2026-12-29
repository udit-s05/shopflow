package com.shopflow.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.verify;

import java.time.Instant;
import java.util.UUID;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mail.MailSendException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;

import com.shopflow.common.event.PasswordChangedEvent;

@ExtendWith(MockitoExtension.class)
class PasswordChangedMailListenerTest {

    private static final String EMAIL = "alice@example.com";
    private static final Instant CHANGED_AT = Instant.parse("2026-12-03T10:00:00Z");

    @Mock
    private JavaMailSender mailSender;

    private PasswordChangedMailListener listener;

    @BeforeEach
    void setUp() {
        listener = new PasswordChangedMailListener(mailSender);
    }

    private static PasswordChangedEvent event() {
        return new PasswordChangedEvent(UUID.randomUUID(), UUID.randomUUID(), EMAIL, CHANGED_AT);
    }

    @Test
    void sendsAlertEmailToTheAccountOwner() {
        listener.onPasswordChanged(event());

        ArgumentCaptor<SimpleMailMessage> captor = ArgumentCaptor.forClass(SimpleMailMessage.class);
        verify(mailSender).send(captor.capture());
        SimpleMailMessage sent = captor.getValue();

        assertThat(sent.getTo()).containsExactly(EMAIL);
        assertThat(sent.getFrom()).isEqualTo("no-reply@shopflow.local");
        assertThat(sent.getSubject()).isEqualTo("Your ShopFlow password was changed");
        assertThat(sent.getText())
                .contains("2026-12-03T10:00:00Z")
                .contains("signed out on all devices");
    }

    @Test
    void mailServerFailureIsLoggedNotThrown() {
        doThrow(new MailSendException("SMTP down")).when(mailSender).send(any(SimpleMailMessage.class));

        assertThatCode(() -> listener.onPasswordChanged(event())).doesNotThrowAnyException();
    }
}
