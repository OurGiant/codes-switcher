package com.ourgiant.crypt.crypto.ssh;

/** Throwaway keys: OpenSSH files from ssh-keygen and their .ppk conversions from PuTTYgen 0.81. */
final class PuttyFixtures {

    static final String ED_OPENSSH = """
            -----BEGIN OPENSSH PRIVATE KEY-----
            b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
            QyNTUxOQAAACBT4TpFAE6LA06OsH+FRnbfyHdL28KFKxfPhVsNuAzTcAAAAIiaR96hmkfe
            oQAAAAtzc2gtZWQyNTUxOQAAACBT4TpFAE6LA06OsH+FRnbfyHdL28KFKxfPhVsNuAzTcA
            AAAEBFlgqy1uTRwmrPkHen92vvdUdiasCH+AE/dbWfsmeRQ1PhOkUATosDTo6wf4VGdt/I
            d0vbwoUrF8+FWw24DNNwAAAABGVkIGMB
            -----END OPENSSH PRIVATE KEY-----
            """;
    static final String ED_PUB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFPhOkUATosDTo6wf4VGdt/Id0vbwoUrF8+FWw24DNNw ed c";
    static final String ED_V3 = """
            PuTTY-User-Key-File-3: ssh-ed25519
            Encryption: none
            Comment: ed c
            Public-Lines: 2
            AAAAC3NzaC1lZDI1NTE5AAAAIFPhOkUATosDTo6wf4VGdt/Id0vbwoUrF8+FWw24
            DNNw
            Private-Lines: 1
            AAAAIEWWCrLW5NHCas+Qd6f3a+91R2JqwIf4AT91tZ+yZ5FD
            Private-MAC: 49aa7bc77f8fb6d37cc529142723bd573981120b9639c76433b50e9035c9fe24
            """;
    /** Passphrase {@link #PASSPHRASE}; Argon2id m=8192 t=21 p=1. */
    static final String ED_V3_ENCRYPTED = """
            PuTTY-User-Key-File-3: ssh-ed25519
            Encryption: aes256-cbc
            Comment: ed c
            Public-Lines: 2
            AAAAC3NzaC1lZDI1NTE5AAAAIFPhOkUATosDTo6wf4VGdt/Id0vbwoUrF8+FWw24
            DNNw
            Key-Derivation: Argon2id
            Argon2-Memory: 8192
            Argon2-Passes: 21
            Argon2-Parallelism: 1
            Argon2-Salt: 157fab87722ab153ae51c1f35c3ca9f7
            Private-Lines: 1
            bM3I5gghKShlIQ4zo5/sUALGUkuSRtdSbmH6JnPTWLdTef+pup/c3K2yK55sFRGo
            Private-MAC: 7ebcd65137ffad246845f2d58b5c07d14ac6aefd2f331a55344c0d04e5bd38f2
            """;
    /** Passphrase {@link #PASSPHRASE}. */
    static final String ED_V2_ENCRYPTED = """
            PuTTY-User-Key-File-2: ssh-ed25519
            Encryption: aes256-cbc
            Comment: ed c
            Public-Lines: 2
            AAAAC3NzaC1lZDI1NTE5AAAAIFPhOkUATosDTo6wf4VGdt/Id0vbwoUrF8+FWw24
            DNNw
            Private-Lines: 1
            hSDA211Yof4nmZWRCWprXTWXfvvzV/1N67NOHyWWqaAZiusosOwtU3RJLjDEc2dM
            Private-MAC: 4610e0c1aeca0e1e00ee2da306a4d74f00efd652
            """;
    static final String RSA_V3 = """
            PuTTY-User-Key-File-3: ssh-rsa
            Encryption: none
            Comment: rsa c
            Public-Lines: 4
            AAAAB3NzaC1yc2EAAAADAQABAAAAgQCeZl8gMtCeP8GdJRYuETOlLs8/x+syV02s
            pqm2a5a3t6WBWJnd1Is8hTeGD9Nb19VvFmHuj4MaLu0PU4dQSUZFHW438V9wsUa3
            0u8RSznTQqU7wcjTT/QaybuQ91JSWdCiNF6kp0TxJR8QhVxpt0LWV+YE7/mAyr7v
            ejAUQhakcQ==
            Private-Lines: 8
            AAAAgFeWhf1Y+/C1koshqc0ZZ/RsGN/M3Wo9yk6w7eFYRsQaAaOvaY23bLKve09f
            SuFbTMMbnlV69+SvlBhIeOdVTUwlyhhiRlfeth11hY7o+PbmLcRde/0Yp5dOdT5u
            czVgIgwNHIpviYP4kif2dCS/M2T0lKJak6fRSgRK21Ufy3vNAAAAQQDMm5eAVtbl
            PNn3aYSH55InJlRh4bnmPDb/37wvlQTG/f/z+97f9JE2HQTonNBHGbqkt7NPflau
            wrvX/VizLuNzAAAAQQDGL5Veipo6QSZjanLP95YISI4S+l+XZAJ2AnryYbBASBM1
            B4qdgFDi4LoNOV0g5ix2po1eEDWjdOzLaAhCsweLAAAAQCp04+TmKM0V/6fjIpUe
            4PBAulj9CnD4z4+4Y2fU2VQ14PIESPs8YSnQ1PDbWCynIDrM6YqUjlLQkFWTYIC6
            urs=
            Private-MAC: 42f1a545f722a1350efb778f26d2a67fc8a41ba600999a956d216c58f8a3d27a
            """;
    static final String RSA_PUB = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQCeZl8gMtCeP8GdJRYuETOlLs8/x+syV02spqm2a5a3t6WBWJnd1Is8hTeGD9Nb19VvFmHuj4MaLu0PU4dQSUZFHW438V9wsUa30u8RSznTQqU7wcjTT/QaybuQ91JSWdCiNF6kp0TxJR8QhVxpt0LWV+YE7/mAyr7vejAUQhakcQ== rsa c";
    static final String EC_V2 = """
            PuTTY-User-Key-File-2: ecdsa-sha2-nistp256
            Encryption: none
            Comment: ec c
            Public-Lines: 3
            AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBJbUZoXSttdT
            aJ72zIgQK3VrQ85sg5lwRhG99uWkwI1RtPfLoYQ/DmI4vc16CbbxjyVRFPJiEmE4
            T9TzDbOjXJw=
            Private-Lines: 1
            AAAAIDxykZP+bBc2uJ+OUmQon/l4jncepHQmKybGuAVnIO9b
            Private-MAC: e9f596c76f456a07ec63d7b17aa916334bc4ff37
            """;
    static final String EC_PUB = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBJbUZoXSttdTaJ72zIgQK3VrQ85sg5lwRhG99uWkwI1RtPfLoYQ/DmI4vc16CbbxjyVRFPJiEmE4T9TzDbOjXJw= ec c";
    static final String PASSPHRASE = "hunter2";

    private PuttyFixtures() {
    }
}
