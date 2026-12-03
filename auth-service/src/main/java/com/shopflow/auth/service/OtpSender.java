package com.shopflow.auth.service;

import com.shopflow.common.event.OtpPurpose;

public interface OtpSender {

    void send(String email, String otp, OtpPurpose purpose);
}
