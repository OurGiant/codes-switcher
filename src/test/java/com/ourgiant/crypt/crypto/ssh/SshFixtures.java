package com.ourgiant.crypt.crypto.ssh;

/** Throwaway keys made with OpenSSH's ssh-keygen, with the values it printed for them. */
final class SshFixtures {

    static final String ED_PUB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAJScgbhQ1jN8t7pz7Zk6UrTuOfxO8QFtYWGuyWMDTdz fixture@example";
    static final String ED_SHA256 = "SHA256:WhD9eztjXOMh3BsBv3eMRp659OL5M9snAA8wmsoCsmM";
    static final String ED_MD5 = "MD5:f4:66:67:d4:99:1b:9b:00:b6:d3:f1:58:27:5e:b6:32";
    static final String ED_RANDOMART = """
            +--[ED25519 256]--+
            |      ..         |
            |       .+   .    |
            |      .o +   o   |
            |o     o.  +   +  |
            |.o . .  S  * + B |
            |oE. o  o  . * # +|
            |.. .  .    o O O.|
            |            * *++|
            |           . +o=B|
            +----[SHA256]-----+
            """;

    /** {@link #ED_PUB}'s private key, passphrase {@link #ED_PASSPHRASE} (aes256-ctr, bcrypt 16 rounds). */
    static final String ED_PRIVATE = """
            -----BEGIN OPENSSH PRIVATE KEY-----
            b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABC76hBv4/
            +j5zAiGX7vyc3qAAAAGAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIAJScgbhQ1jN8t7p
            z7Zk6UrTuOfxO8QFtYWGuyWMDTdzAAAAoAwyEFUth3Bv5E2vCvkszo2TP56U/+7S7d+wX0
            Xcz3wvakBSrY/5HOp9cHqlldJJr2MEJK7rVACE5CtDhbufUEdI/egfdOhgpUVJVvVEtbwn
            WcEmdbWuWZAqgWXEKOSwr14VoAATgwJpF7n0znbVWFuoRueTnif/rS3Pcb4nMcJXbgg0Uq
            t9ZtWZDIRGRmkJXPzkFf58ajCVqsN6BZMrXkg=
            -----END OPENSSH PRIVATE KEY-----
            """;
    static final String ED_PASSPHRASE = "correct horse";

    static final String EC384_PUB = "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBDojq9f5QkGcR9BoKRUoAdJiOW7hgqvyUviIL8kG3VgMy8ey7eBxeZeXlIKgWcj/RHl/BCbgeP1AsHem7zHuRqaJL1wwIJBPNh/UhccuWz7SYXloKdoN4B529zQa0TtDFw== ec fixture";
    static final String EC384_SHA256 = "SHA256:dZUF2FdduQSRCmRoCumP4V/NFjiQVjaatJHxby5STzk";

    /**
     * {@link #ED_PUB} signed by the {@link #EC384_PUB} key: {@code ssh-keygen -s ec -I alice-cert -n alice,bob
     * -V 20250101:20350101 -O force-command=/bin/true}.
     */
    static final String ED_CERT = "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIP1k+bKc4AH51Konqiv04EOWIAAth7uPvHi/Au4WNPVpAAAAIAJScgbhQ1jN8t7pz7Zk6UrTuOfxO8QFtYWGuyWMDTdzAAAAAAAAAAAAAAABAAAACmFsaWNlLWNlcnQAAAAQAAAABWFsaWNlAAAAA2JvYgAAAABndIWAAAAAAHpDK4AAAAAiAAAADWZvcmNlLWNvbW1hbmQAAAANAAAACS9iaW4vdHJ1ZQAAAIIAAAAVcGVybWl0LVgxMS1mb3J3YXJkaW5nAAAAAAAAABdwZXJtaXQtYWdlbnQtZm9yd2FyZGluZwAAAAAAAAAWcGVybWl0LXBvcnQtZm9yd2FyZGluZwAAAAAAAAAKcGVybWl0LXB0eQAAAAAAAAAOcGVybWl0LXVzZXItcmMAAAAAAAAAAAAAAIgAAAATZWNkc2Etc2hhMi1uaXN0cDM4NAAAAAhuaXN0cDM4NAAAAGEEOiOr1/lCQZxH0GgpFSgB0mI5buGCq/JS+IgvyQbdWAzLx7Lt4HF5l5eUgqBZyP9EeX8EJuB4/UCwd6bvMe5GpokvXDAgkE82H9SFxy5bPtJheWgp2g3gHnb3NBrRO0MXAAAAgwAAABNlY2RzYS1zaGEyLW5pc3RwMzg0AAAAaAAAADBuj7P+LcUC5q/OWIJ5Dgp4fbGKcLd8iFekAdJttpYdNGcZtfdLo1S5rfjEmgX20nkAAAAwJjnvRejXm5kMoWhCs/4mvUQq8xMJfpenyBgCGgTlcj7+zqZz+CoRtWd49jxSoGAr fixture@example";

    private SshFixtures() {
    }
}
