package com.shopflow.auth.service;

import org.springframework.stereotype.Service;

import com.shopflow.common.event.OtpPurpose;

import lombok.extern.slf4j.Slf4j;

@Slf4j 
@Service 
public class OtpService {
    
    public void sendOtp(String email, OtpPurpose purpose) {
        log.info("OTP requested for {} with purpose {} ", email, purpose);
    }
}
