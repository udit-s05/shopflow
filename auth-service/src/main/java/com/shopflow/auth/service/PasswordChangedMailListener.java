package com.shopflow.auth.service;

import org.springframework.mail.MailException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;

import com.shopflow.common.event.PasswordChangedEvent;

import lombok.extern.slf4j.Slf4j;

@Slf4j
@Component
public class PasswordChangedMailListener {
    
    private static final String FROM = "no-reply@shopflow.local";

    private final JavaMailSender mailSender;

    public PasswordChangedMailListener(JavaMailSender mailSender) {
        this.mailSender = mailSender;
    }

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT) 
    public void onPasswordChanged(PasswordChangedEvent event) {
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(FROM);
        message.setTo(event.email());
        message.setSubject("Your ShopFlow password was changed");
        message.setText("The password for your ShopFlow account was changed at " + event.occurredAt() + " (UTC).\n\n"
                + "You have been signed out on all devices. If this wasn't you, reset your password again right away.");
        try{
            mailSender.send(message);
        } catch (MailException ex) {
            log.warn("Could not send password-changed alert for user {}", event.userId(), ex);
        }
    }
}
