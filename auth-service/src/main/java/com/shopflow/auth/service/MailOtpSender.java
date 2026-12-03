package com.shopflow.auth.service;

import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Component;

import com.shopflow.common.event.OtpPurpose;

@Component
public class MailOtpSender implements OtpSender {
    
    private static final String FROM = "no-reply@shopflow.local";

    private final JavaMailSender mailSender;

    public MailOtpSender (JavaMailSender mailSender) {
        this.mailSender = mailSender;
    }

    @Override 
    public void send(String email, String otp, OtpPurpose purpose) {
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(FROM);
        message.setTo(email);
        message.setSubject(subjectFor(purpose));
        message.setText("Your ShopFlow verification code is " + otp + ".\n\n" + "It expires in " + OtpService.OTP_TTL.toMinutes() + " minutes. If you did not request this code, you can ignore this email.");
        mailSender.send(message);
    }

    private static String subjectFor(OtpPurpose purpose) {
        return switch(purpose) {
            case VERIFY_EMAIL -> "Verify your ShopFlow email";
            case LOGIN -> "Your ShopFlow login code";
            case RESET_PASSWORD -> "Reset your ShopFlow password";
        };
    }
}
