package com.shopflow.auth.controller;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;

class JwksControllerTest {

    @Test
    @SuppressWarnings("unchecked")
    void publishesOnlyThePublicKey() throws Exception {
        RSAKey rsaKey = new RSAKeyGenerator(2048).keyID("test-key").generate();

        Map<String, Object> body = new JwksController(rsaKey).jwks();

        List<Map<String, Object>> keys = (List<Map<String, Object>>) body.get("keys");
        assertThat(keys).hasSize(1);
        assertThat(keys.get(0))
                .containsEntry("kid", "test-key")
                .containsEntry("kty", "RSA")
                .containsKeys("n", "e")
                .doesNotContainKey("d");
    }
}
