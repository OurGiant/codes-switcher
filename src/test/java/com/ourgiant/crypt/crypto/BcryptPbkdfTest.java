package com.ourgiant.crypt.crypto;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.*;

class BcryptPbkdfTest {

    private static byte[] kdf(String pw, String salt, int len, int rounds) {
        return BcryptPbkdf.derive(pw.getBytes(StandardCharsets.UTF_8), salt.getBytes(StandardCharsets.UTF_8), len, rounds);
    }

    @Test
    void matchesPublishedVector() {
        // The bcrypt_pbkdf vector used by pyca/bcrypt and other ports of OpenBSD's implementation.
        assertEquals("5bbf0cc293587f1c3635555c27796598d47e579071bf427e9d8fbe842aba34d9",
                HexFormat.of().formatHex(kdf("password", "salt", 32, 4)));
    }

    @Test
    void longerOutputsInterleaveBlocks() {
        byte[] k48 = kdf("password", "salt", 48, 2);
        byte[] k32 = kdf("password", "salt", 32, 2);
        assertEquals(48, k48.length);
        // Output bytes are spread across blocks (stride), so a shorter key isn't a prefix of a longer one.
        assertFalse(java.util.Arrays.equals(k32, java.util.Arrays.copyOf(k48, 32)));
    }

    @Test
    void rejectsBadParameters() {
        assertThrows(IllegalArgumentException.class, () -> kdf("p", "s", 32, 0));
        assertThrows(IllegalArgumentException.class, () -> kdf("p", "", 32, 1));
        assertThrows(IllegalArgumentException.class, () -> kdf("p", "s", 0, 1));
    }
}
