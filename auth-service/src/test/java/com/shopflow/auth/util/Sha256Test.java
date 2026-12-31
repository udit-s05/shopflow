package com.shopflow.auth.util;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class Sha256Test {

    /** Published SHA-256 result for "abc". Other tests only compare Sha256 with itself, so this one pins the algorithm. */
    @Test
    void hexMatchesTheKnownSha256Value() {
        assertThat(Sha256.hex("abc"))
                .isEqualTo("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
}
