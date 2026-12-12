package com.shopflow.auth.service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.HexFormat;

import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import com.shopflow.auth.exception.InvalidOtpException;
import com.shopflow.auth.exception.TooManyRequestsException;
import com.shopflow.common.event.OtpPurpose;

@Service 
public class OtpService {

    static final Duration OTP_TTL = Duration.ofMinutes(5);
    static final Duration REQUEST_WINDOW = Duration.ofMinutes(15);
    static final int MAX_REQUESTS = 3;
    static final int MAX_ATTEMPTS = 5;

    private final StringRedisTemplate redis;
    private final OtpSender otpSender;
    private final SecureRandom secureRandom = new SecureRandom();

    public OtpService(StringRedisTemplate redis, OtpSender otpSender) {
        this.redis = redis;
        this.otpSender = otpSender;
    }
    
    public void checkRequestLimit(String email) {
        long count = incrementWithTtl(requestsKey(email), REQUEST_WINDOW);
        if (count > MAX_REQUESTS) {
            throw new TooManyRequestsException("OTP limit reached, try again later");
        }
    }

    public void sendOtp(String email, OtpPurpose purpose) {
        checkRequestLimit(email);

        String otp = String.format("%06d", secureRandom.nextInt(1_000_000));
        redis.opsForValue().set(otpKey(purpose, email), sha256(otp), OTP_TTL);
        redis.delete(attemptsKey(purpose, email));

        otpSender.send(email, otp, purpose);
    }

    public void verifyOtp(String email, OtpPurpose purpose, String otp) {
        String otpKey = otpKey(purpose, email);
        String attemptsKey = attemptsKey(purpose, email);

        String stored = redis.opsForValue().get(otpKey);
        if(stored == null) {
            throw new InvalidOtpException("OTP expired or not requested");
        }

        long attempts = incrementWithTtl(attemptsKey, OTP_TTL);
        if(attempts > MAX_ATTEMPTS) {
            redis.delete(otpKey);
            throw new InvalidOtpException("Too many attempts");
        }

        byte[] expected = stored.getBytes(StandardCharsets.UTF_8);
        byte[] actual = sha256(otp).getBytes(StandardCharsets.UTF_8);
        if(!MessageDigest.isEqual(expected, actual)) {
            throw new InvalidOtpException("Invalid OTP");
        }

        redis.delete(otpKey);
        redis.delete(attemptsKey);
    }

    /**
     * INCR + EXPIRE are two separate Redis calls. If the app dies between them the key would
     * never expire and the user would be locked out forever. Checking for "no TTL" (-1) on
     * every call means the next request repairs such a key instead of only the first one.
     */
    private long incrementWithTtl(String key, Duration ttl) {
        Long count = redis.opsForValue().increment(key);
        if (count == null) {
            throw new IllegalStateException("Redis INCR returned null for " + key);
        }
        Long currentTtl = redis.getExpire(key);
        if (currentTtl == null || currentTtl == -1) {
            redis.expire(key, ttl);
        }
        return count;
    }

    static String otpKey(OtpPurpose purpose, String email) {
        return "otp:" + purpose + ":" + email;
    }

    static String attemptsKey(OtpPurpose purpose, String email) {
        return "otp:attempts:" + purpose + ":" + email;
    }

    static String requestsKey(String email) {
        return "otp:requests:" + email;
    }

    static String sha256(String value) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }
}
