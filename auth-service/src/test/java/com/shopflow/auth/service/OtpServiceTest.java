package com.shopflow.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Duration;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;

import com.shopflow.auth.exception.InvalidOtpException;
import com.shopflow.auth.exception.TooManyRequestsException;
import com.shopflow.auth.util.Sha256;
import com.shopflow.common.event.OtpPurpose;

@ExtendWith (MockitoExtension.class)
class OtpServiceTest {
    
    private static final String EMAIL = "alice@example.com";
    private static final OtpPurpose PURPOSE = OtpPurpose.VERIFY_EMAIL;
    private static final String OTP_KEY = "otp:VERIFY_EMAIL:alice@example.com";
    private static final String ATTEMPTS_KEY = "otp:attempts:VERIFY_EMAIL:alice@example.com";
    private static final String REQUESTS_KEY = "otp:requests:alice@example.com";

    @Mock 
    private StringRedisTemplate redis;

    @Mock
    private ValueOperations<String, String> valueOps;

    @Mock 
    private OtpSender otpSender;

    private OtpService otpService;

    @BeforeEach 
    void setUp() {
        when(redis.opsForValue()).thenReturn(valueOps);
        otpService = new OtpService(redis, otpSender);
    }

    @Test 
    void sendOtpStoresOnlyTheHashAndSendsTheCode() {
        when(valueOps.increment(REQUESTS_KEY)).thenReturn(1L);
        when(redis.getExpire(REQUESTS_KEY)).thenReturn(-1L);

        otpService.sendOtp(EMAIL, PURPOSE);

        ArgumentCaptor<String> otpCaptor = ArgumentCaptor.forClass(String.class);
        verify(otpSender).send(eq(EMAIL), otpCaptor.capture(), eq(PURPOSE));
        String otp = otpCaptor.getValue();

        assertThat(otp).matches("\\d{6}");
        verify(valueOps).set(OTP_KEY, Sha256.hex(otp), Duration.ofMinutes(5));
        verify(redis).expire(REQUESTS_KEY, Duration.ofMinutes(15));
        verify(redis).delete(ATTEMPTS_KEY);
    }

    @Test
    void fourthRequestWithinWindowThrows() {
        when(valueOps.increment(REQUESTS_KEY)).thenReturn(4L);

        assertThatThrownBy(() -> otpService.sendOtp(EMAIL, PURPOSE))
            .isInstanceOf(TooManyRequestsException.class);

        verify(otpSender, never()).send(anyString(), anyString(), any());
        verify(valueOps, never()).set(anyString(), anyString(), any(Duration.class));
    }

    @Test 
    void expiredOtpThrows() {
        when(valueOps.get(OTP_KEY)).thenReturn(null);

        assertThatThrownBy(() -> otpService.verifyOtp(EMAIL, PURPOSE, "123456"))
                .isInstanceOf(InvalidOtpException.class)
                .hasMessageContaining("expired");
    }

    @Test 
    void sixthWrongAttemptDeletesTheOtp() {
        when(valueOps.get(OTP_KEY)).thenReturn(Sha256.hex("123456"));
        when(valueOps.increment(ATTEMPTS_KEY)).thenReturn(6L);

        assertThatThrownBy(() -> otpService.verifyOtp(EMAIL, PURPOSE, "000000"))
                .isInstanceOf(InvalidOtpException.class)
                .hasMessage("Too many attempts");

        verify(redis).delete(OTP_KEY);
    }

    @Test 
    void correctOtpPassesAndIsDeleted() {
        when(valueOps.get(OTP_KEY)).thenReturn(Sha256.hex("123456"));
        when(valueOps.increment(ATTEMPTS_KEY)).thenReturn(1L);

        otpService.verifyOtp(EMAIL, PURPOSE, "123456");

        verify(redis).delete(OTP_KEY);
        verify(redis).delete(ATTEMPTS_KEY);
    }
    
    @Test 
    void wrongOtpIsRejectedButCodeIsKept() {
        when(valueOps.get(OTP_KEY)).thenReturn(Sha256.hex("123456"));
        when(valueOps.increment(ATTEMPTS_KEY)).thenReturn(2L);
        when(redis.getExpire(ATTEMPTS_KEY)).thenReturn(300L);

        assertThatThrownBy(() -> otpService.verifyOtp(EMAIL, PURPOSE, "000000"))
                .isInstanceOf(InvalidOtpException.class)
                .hasMessage("Invalid OTP");

        verify(redis, never()).delete(OTP_KEY);
    }
}
