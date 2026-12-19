package com.ourgiant.crypt.crypto;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.*;

class Argon2idTest {

    private static byte[] filled(int len, int value) {
        byte[] b = new byte[len];
        Arrays.fill(b, (byte) value);
        return b;
    }

    @Test
    void matchesRfc9106TestVector() {
        // RFC 9106 §5.3: Argon2id, m=32 KiB, t=3, p=4, with secret and associated data.
        byte[] tag = Argon2id.hash(filled(32, 1), filled(16, 2), filled(8, 3), filled(12, 4), 32, 3, 4, 32);
        assertEquals("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659", HexFormat.of().formatHex(tag));
    }

    @Test
    void longTagsUseExtendedHash() {
        byte[] t80 = Argon2id.hash("pw".getBytes(), "saltsalt".getBytes(), new byte[0], new byte[0], 64, 1, 1, 80);
        assertEquals(80, t80.length);
        assertArrayEquals(t80, Argon2id.hash("pw".getBytes(), "saltsalt".getBytes(), new byte[0], new byte[0], 64, 1, 1, 80));
    }

    @Test
    void rejectsBadParameters() {
        assertThrows(IllegalArgumentException.class, () -> Argon2id.hash(new byte[0], new byte[8], new byte[0], new byte[0], 7, 1, 1, 32));
        assertThrows(IllegalArgumentException.class, () -> Argon2id.hash(new byte[0], new byte[8], new byte[0], new byte[0], 64, 0, 1, 32));
    }
}
