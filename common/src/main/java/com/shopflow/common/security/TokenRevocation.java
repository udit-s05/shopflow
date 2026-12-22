package com.shopflow.common.security;

public final class TokenRevocation {
    
    private TokenRevocation() {

    }

    public static String denylist(String jti) {
        return "denylist:" + jti;
    }

    public static String tokensValidAfter(String userId) {
        return "user:tokens-valid-after:" + userId;
    }
}
