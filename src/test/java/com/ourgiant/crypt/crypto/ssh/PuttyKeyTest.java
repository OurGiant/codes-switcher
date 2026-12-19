package com.ourgiant.crypt.crypto.ssh;

import com.ourgiant.crypt.crypto.ssh.SshKeys.KeyType;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;

import static com.ourgiant.crypt.crypto.ssh.PuttyFixtures.*;
import static org.junit.jupiter.api.Assertions.*;

class PuttyKeyTest {

    @Test
    void readsUnencryptedV3() {
        PuttyKey.Decoded d = PuttyKey.decode(ED_V3, null);
        assertEquals(3, d.version());
        assertFalse(d.encrypted());
        assertEquals(ED_PUB, d.publicKey().toLine());
        OpenSshPrivateKey.Decoded openssh = OpenSshPrivateKey.decode(ED_OPENSSH, null);
        assertArrayEquals(openssh.keys().getPrivate().getEncoded(), d.keys().getPrivate().getEncoded());
    }

    @Test
    void readsArgon2EncryptedV3() {
        PuttyKey.Decoded d = PuttyKey.decode(ED_V3_ENCRYPTED, PASSPHRASE.toCharArray());
        assertTrue(d.encrypted());
        assertEquals(ED_PUB, d.publicKey().toLine());
        assertArrayEquals(OpenSshPrivateKey.decode(ED_OPENSSH, null).keys().getPrivate().getEncoded(), d.keys().getPrivate().getEncoded());
        assertThrows(OpenSshPrivateKey.WrongPassphraseException.class, () -> PuttyKey.decode(ED_V3_ENCRYPTED, "nope".toCharArray()));
        assertThrows(OpenSshPrivateKey.PassphraseRequiredException.class, () -> PuttyKey.decode(ED_V3_ENCRYPTED, null));
    }

    @Test
    void readsV2() {
        PuttyKey.Decoded d = PuttyKey.decode(ED_V2_ENCRYPTED, PASSPHRASE.toCharArray());
        assertEquals(2, d.version());
        assertEquals(ED_PUB, d.publicKey().toLine());
        assertEquals(EC_PUB, PuttyKey.decode(EC_V2, null).publicKey().toLine());
    }

    @Test
    void readsRsaAndChecksPrivateMatchesPublic() throws Exception {
        PuttyKey.Decoded d = PuttyKey.decode(RSA_V3, null);
        assertEquals(RSA_PUB, d.publicKey().toLine());
        java.security.Signature s = java.security.Signature.getInstance("SHA256withRSA");
        s.initSign(d.keys().getPrivate());
        s.update(new byte[]{1});
        byte[] sig = s.sign();
        s.initVerify(d.keys().getPublic());
        s.update(new byte[]{1});
        assertTrue(s.verify(sig));
    }

    @Test
    void detectsAlteredFiles() {
        String altered = ED_V3.replace("Comment: ed c", "Comment: ed d");
        assertThrows(SshFormatException.class, () -> PuttyKey.decode(altered, null));
        assertThrows(SshFormatException.class, () -> PuttyKey.decode("PuTTY-User-Key-File-1: ssh-rsa\n", null));
        assertThrows(SshFormatException.class, () -> PuttyKey.decode("hello", null));
    }

    @ParameterizedTest
    @EnumSource(value = KeyType.class, names = {"ED25519", "ECDSA_P384", "RSA_2048"})
    void roundTripsBothVersions(KeyType type) throws Exception {
        KeyPair kp = SshKeys.generate(type);
        for (int version : new int[]{2, 3}) {
            for (char[] pass : new char[][]{null, "pässword".toCharArray()}) {
                String ppk = PuttyKey.encode(kp, "my key", pass == null ? null : pass.clone(), version, 64, 2);
                assertTrue(ppk.startsWith("PuTTY-User-Key-File-" + version + ": "));
                PuttyKey.Decoded d = PuttyKey.decode(ppk, pass);
                assertEquals(version, d.version());
                assertEquals(pass != null, d.encrypted());
                assertEquals("my key", d.comment());
                assertArrayEquals(kp.getPrivate().getEncoded(), d.keys().getPrivate().getEncoded());
            }
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"none", "aes256-cbc"})
    void writesHeadersPuttyExpects(String encryption) throws Exception {
        KeyPair kp = SshKeys.generate(KeyType.ED25519);
        String ppk = PuttyKey.encode(kp, "c", encryption.equals("none") ? null : "x".toCharArray(), 3, 64, 1);
        assertTrue(ppk.contains("\nEncryption: " + encryption + "\n"));
        assertEquals(encryption.equals("none") ? -1 : ppk.indexOf("Key-Derivation: Argon2id"), ppk.indexOf("Key-Derivation"));
        assertTrue(ppk.lines().allMatch(l -> l.length() <= 64 || l.contains(": ")));
    }
}
