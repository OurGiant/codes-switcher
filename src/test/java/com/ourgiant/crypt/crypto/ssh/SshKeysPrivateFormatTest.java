package com.ourgiant.crypt.crypto.ssh;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.security.KeyPair;

import static org.junit.jupiter.api.Assertions.*;

class SshKeysPrivateFormatTest {

    @ParameterizedTest
    @EnumSource(SshKeys.PrivateFormat.class)
    void convertsBetweenFormats(SshKeys.PrivateFormat format) throws Exception {
        SshKeys.PrivateKeyFile from = SshKeys.readPrivateKey(PuttyFixtures.ED_V2_ENCRYPTED, PuttyFixtures.PASSPHRASE.toCharArray());
        assertEquals(SshKeys.PrivateFormat.PPK2, from.format());
        String out = SshKeys.writePrivateKey(from.keys(), "converted", null, format);
        assertTrue(SshKeys.looksLikePrivateKey(out));
        SshKeys.PrivateKeyFile back = SshKeys.readPrivateKey(out, null);
        assertEquals(format, back.format());
        assertEquals("converted", back.comment());
        assertArrayEquals(from.keys().getPrivate().getEncoded(), back.keys().getPrivate().getEncoded());
        assertEquals(SshPublicKey.parseLine(PuttyFixtures.ED_PUB), SshKeys.readPublicKey(out).key());
    }

    @Test
    void publicHalfOfPpkNeedsNoPassphrase() {
        SshKeys.Found f = SshKeys.readPublicKey(PuttyFixtures.ED_V3_ENCRYPTED);
        assertEquals(SshKeys.Source.PUTTY_KEY, f.source());
        assertEquals(PuttyFixtures.ED_PUB, f.key().toLine());
        PuttyKey.Info info = PuttyKey.info(PuttyFixtures.ED_V3_ENCRYPTED);
        assertEquals(3, info.version());
        assertEquals("aes256-cbc", info.encryption());
    }

    @Test
    void refusesOtherText() {
        assertThrows(SshFormatException.class, () -> SshKeys.readPrivateKey("ssh-ed25519 AAAA", null));
        assertThrows(SshFormatException.class, () -> SshKeys.writePrivateKey((KeyPair) null, "", null, SshKeys.PrivateFormat.OPENSSH));
    }
}
