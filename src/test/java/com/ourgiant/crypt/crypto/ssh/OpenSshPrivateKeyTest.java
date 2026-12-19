package com.ourgiant.crypt.crypto.ssh;

import com.ourgiant.crypt.crypto.ssh.SshKeys.KeyType;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.security.KeyPair;
import java.security.Signature;

import static com.ourgiant.crypt.crypto.ssh.SshFixtures.*;
import static org.junit.jupiter.api.Assertions.*;

class OpenSshPrivateKeyTest {

    @Test
    void decryptsKeyWrittenBySshKeygen() throws Exception {
        OpenSshPrivateKey.Decoded d = OpenSshPrivateKey.decode(ED_PRIVATE, ED_PASSPHRASE.toCharArray());
        assertTrue(d.encrypted());
        assertEquals("aes256-ctr", d.cipher());
        assertEquals(ED_PUB, d.publicKey().toLine());
        assertSignsAndVerifies(d.keys(), "Ed25519");
    }

    @Test
    void publicHalfIsReadableWithoutPassphrase() {
        assertEquals(ED_SHA256, OpenSshPrivateKey.publicKeyOf(ED_PRIVATE).sha256Fingerprint());
        assertEquals(SshKeys.Source.OPENSSH_PRIVATE_KEY, SshKeys.readPublicKey(ED_PRIVATE).source());
    }

    @Test
    void reportsMissingAndWrongPassphrase() {
        assertThrows(OpenSshPrivateKey.PassphraseRequiredException.class, () -> OpenSshPrivateKey.decode(ED_PRIVATE, null));
        assertThrows(OpenSshPrivateKey.WrongPassphraseException.class,
                () -> OpenSshPrivateKey.decode(ED_PRIVATE, "wrong horse".toCharArray()));
    }

    @ParameterizedTest
    @EnumSource(value = KeyType.class, names = {"ED25519", "ECDSA_P384", "RSA_2048"})
    void roundTripsUnencrypted(KeyType type) throws Exception {
        KeyPair kp = SshKeys.generate(type);
        String pem = OpenSshPrivateKey.encode(kp, "round trip", null);
        assertTrue(pem.startsWith(OpenSshPrivateKey.BEGIN));
        assertTrue(pem.lines().allMatch(l -> l.length() <= 70 || l.startsWith("-----")));
        OpenSshPrivateKey.Decoded d = OpenSshPrivateKey.decode(pem, null);
        assertFalse(d.encrypted());
        assertEquals("round trip", d.comment());
        assertEquals("round trip", OpenSshPrivateKey.publicKeyOf(pem).comment());
        assertEquals(SshPublicKey.of(kp.getPublic(), ""), d.publicKey());
        assertArrayEquals(kp.getPrivate().getEncoded(), d.keys().getPrivate().getEncoded());
    }

    @Test
    void roundTripsWithPassphrase() throws Exception {
        KeyPair kp = SshKeys.generate(KeyType.ECDSA_P256);
        // Two rounds keep the test fast; the format is the same as the default 16.
        String pem = OpenSshPrivateKey.encode(kp, "c", "pässwörd".toCharArray(), 2);
        assertThrows(OpenSshPrivateKey.PassphraseRequiredException.class, () -> OpenSshPrivateKey.decode(pem, new char[0]));
        OpenSshPrivateKey.Decoded d = OpenSshPrivateKey.decode(pem, "pässwörd".toCharArray());
        assertTrue(d.encrypted());
        assertSignsAndVerifies(d.keys(), "SHA256withECDSA");
    }

    @Test
    void rejectsOtherInput() {
        assertThrows(SshFormatException.class, () -> OpenSshPrivateKey.decode("hello", null));
        assertThrows(SshFormatException.class,
                () -> OpenSshPrivateKey.decode(OpenSshPrivateKey.BEGIN + "\nAAAA\n" + OpenSshPrivateKey.END, null));
    }

    private static void assertSignsAndVerifies(KeyPair kp, String alg) throws Exception {
        Signature s = Signature.getInstance(alg);
        s.initSign(kp.getPrivate());
        s.update(new byte[]{1, 2, 3});
        byte[] sig = s.sign();
        Signature v = Signature.getInstance(alg);
        v.initVerify(kp.getPublic());
        v.update(new byte[]{1, 2, 3});
        assertTrue(v.verify(sig));
    }
}
