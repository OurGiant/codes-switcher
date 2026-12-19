package com.ourgiant.crypt.crypto;

/**
 * Argon2id (RFC 9106, version 0x13), the memory-hard key derivation PuTTY uses for
 * passphrase-protected {@code .ppk} version 3 files. Lanes are computed one after another, so
 * this uses one thread whatever the parallelism parameter says; the result is the same.
 */
public final class Argon2id {

    private static final int BLOCK_WORDS = 128;   // 1024 bytes
    private static final int SYNC_POINTS = 4;
    private static final int VERSION = 0x13;
    private static final int TYPE_ID = 2;

    private Argon2id() {
    }

    /**
     * @param memoryKiB   m: memory in KiB (at least 8 × parallelism)
     * @param passes      t: number of passes over memory
     * @param parallelism p: number of lanes
     * @param secret      K, may be empty
     * @param associated  X, may be empty
     */
    public static byte[] hash(byte[] password, byte[] salt, byte[] secret, byte[] associated, int memoryKiB, int passes,
                              int parallelism, int tagLength) {
        if (parallelism < 1 || parallelism > 0xFFFFFF || passes < 1 || tagLength < 4 || memoryKiB < 8 * parallelism) {
            throw new IllegalArgumentException("Invalid Argon2 parameters");
        }
        if (memoryKiB > 4 * 1024 * 1024) {
            throw new IllegalArgumentException("Argon2 memory over 4 GiB isn't supported");
        }
        byte[] h0 = initialHash(password, salt, secret, associated, memoryKiB, passes, parallelism, tagLength);

        int segmentLength = memoryKiB / (SYNC_POINTS * parallelism);
        int laneLength = segmentLength * SYNC_POINTS;
        int blockCount = laneLength * parallelism;
        long[][] memory = new long[blockCount][];

        byte[] seed = new byte[h0.length + 8];
        System.arraycopy(h0, 0, seed, 0, h0.length);
        for (int lane = 0; lane < parallelism; lane++) {
            for (int col = 0; col < 2; col++) {
                le32(seed, h0.length, col);
                le32(seed, h0.length + 4, lane);
                memory[lane * laneLength + col] = toWords(longHash(seed, 1024));
            }
        }

        long[] address = new long[BLOCK_WORDS];
        long[] input = new long[BLOCK_WORDS];
        long[] zero = new long[BLOCK_WORDS];
        long[] tmp = new long[BLOCK_WORDS];
        for (int pass = 0; pass < passes; pass++) {
            for (int slice = 0; slice < SYNC_POINTS; slice++) {
                for (int lane = 0; lane < parallelism; lane++) {
                    boolean independent = pass == 0 && slice < 2;
                    if (independent) {
                        java.util.Arrays.fill(input, 0);
                        input[0] = pass;
                        input[1] = lane;
                        input[2] = slice;
                        input[3] = blockCount;
                        input[4] = passes;
                        input[5] = TYPE_ID;
                    }
                    int start = pass == 0 && slice == 0 ? 2 : 0;
                    if (independent && start != 0) {
                        nextAddresses(address, input, zero, tmp);
                    }
                    for (int index = start; index < segmentLength; index++) {
                        int col = slice * segmentLength + index;
                        int cur = lane * laneLength + col;
                        int prev = col == 0 ? cur + laneLength - 1 : cur - 1;

                        long pseudoRandom;
                        if (independent) {
                            if (index % BLOCK_WORDS == 0) {
                                nextAddresses(address, input, zero, tmp);
                            }
                            pseudoRandom = address[index % BLOCK_WORDS];
                        } else {
                            pseudoRandom = memory[prev][0];
                        }
                        int refLane = (int) ((pseudoRandom >>> 32) % parallelism);
                        if (pass == 0 && slice == 0) {
                            refLane = lane;
                        }
                        int refCol = referenceColumn(pass, slice, index, pseudoRandom, refLane == lane, segmentLength, laneLength);
                        long[] ref = memory[refLane * laneLength + refCol];

                        long[] next = compress(memory[prev], ref, tmp);
                        if (pass == 0) {
                            memory[cur] = next.clone();
                        } else {
                            long[] old = memory[cur];
                            for (int w = 0; w < BLOCK_WORDS; w++) {
                                old[w] ^= next[w];
                            }
                        }
                    }
                }
            }
        }

        long[] fin = memory[laneLength - 1].clone();
        for (int lane = 1; lane < parallelism; lane++) {
            long[] last = memory[lane * laneLength + laneLength - 1];
            for (int w = 0; w < BLOCK_WORDS; w++) {
                fin[w] ^= last[w];
            }
        }
        for (long[] b : memory) {
            if (b != null) {
                java.util.Arrays.fill(b, 0);
            }
        }
        return longHash(toBytes(fin), tagLength);
    }

    private static int referenceColumn(int pass, int slice, int index, long pseudoRandom, boolean sameLane, int segmentLength,
                                       int laneLength) {
        long area;
        if (pass == 0) {
            if (slice == 0) {
                area = index - 1;
            } else if (sameLane) {
                area = (long) slice * segmentLength + index - 1;
            } else {
                area = (long) slice * segmentLength + (index == 0 ? -1 : 0);
            }
        } else {
            area = sameLane ? laneLength - segmentLength + index - 1 : laneLength - segmentLength + (index == 0 ? -1 : 0);
        }
        long j1 = pseudoRandom & 0xFFFFFFFFL;
        long x = (j1 * j1) >>> 32;
        long y = (area * x) >>> 32;
        long relative = area - 1 - y;
        long start = pass == 0 || slice == SYNC_POINTS - 1 ? 0 : (long) (slice + 1) * segmentLength;
        return (int) ((start + relative) % laneLength);
    }

    private static void nextAddresses(long[] address, long[] input, long[] zero, long[] tmp) {
        input[6]++;
        long[] once = compress(zero, input, tmp).clone();
        long[] twice = compress(zero, once, tmp);
        System.arraycopy(twice, 0, address, 0, BLOCK_WORDS);
    }

    /** G(X, Y): returns a block (in {@code out}) = P(X ⊕ Y) ⊕ X ⊕ Y. */
    private static long[] compress(long[] x, long[] y, long[] out) {
        long[] r = new long[BLOCK_WORDS];
        for (int i = 0; i < BLOCK_WORDS; i++) {
            r[i] = x[i] ^ y[i];
        }
        long[] q = r.clone();
        for (int i = 0; i < 8; i++) {
            int b = 16 * i;
            permute(q, b, b + 1, b + 2, b + 3, b + 4, b + 5, b + 6, b + 7, b + 8, b + 9, b + 10, b + 11, b + 12, b + 13, b + 14, b + 15);
        }
        for (int i = 0; i < 8; i++) {
            int b = 2 * i;
            permute(q, b, b + 1, b + 16, b + 17, b + 32, b + 33, b + 48, b + 49, b + 64, b + 65, b + 80, b + 81, b + 96, b + 97, b + 112,
                    b + 113);
        }
        for (int i = 0; i < BLOCK_WORDS; i++) {
            out[i] = q[i] ^ r[i];
        }
        return out;
    }

    private static void permute(long[] v, int... i) {
        gb(v, i[0], i[4], i[8], i[12]);
        gb(v, i[1], i[5], i[9], i[13]);
        gb(v, i[2], i[6], i[10], i[14]);
        gb(v, i[3], i[7], i[11], i[15]);
        gb(v, i[0], i[5], i[10], i[15]);
        gb(v, i[1], i[6], i[11], i[12]);
        gb(v, i[2], i[7], i[8], i[13]);
        gb(v, i[3], i[4], i[9], i[14]);
    }

    private static void gb(long[] v, int a, int b, int c, int d) {
        v[a] = v[a] + v[b] + 2 * (v[a] & 0xFFFFFFFFL) * (v[b] & 0xFFFFFFFFL);
        v[d] = Long.rotateRight(v[d] ^ v[a], 32);
        v[c] = v[c] + v[d] + 2 * (v[c] & 0xFFFFFFFFL) * (v[d] & 0xFFFFFFFFL);
        v[b] = Long.rotateRight(v[b] ^ v[c], 24);
        v[a] = v[a] + v[b] + 2 * (v[a] & 0xFFFFFFFFL) * (v[b] & 0xFFFFFFFFL);
        v[d] = Long.rotateRight(v[d] ^ v[a], 16);
        v[c] = v[c] + v[d] + 2 * (v[c] & 0xFFFFFFFFL) * (v[d] & 0xFFFFFFFFL);
        v[b] = Long.rotateRight(v[b] ^ v[c], 63);
    }

    private static byte[] initialHash(byte[] password, byte[] salt, byte[] secret, byte[] associated, int m, int t, int p, int tagLength) {
        Blake2b b = new Blake2b(64);
        byte[] four = new byte[4];
        for (int v : new int[]{p, tagLength, m, t, VERSION, TYPE_ID}) {
            le32(four, 0, v);
            b.update(four, 0, 4);
        }
        for (byte[] field : new byte[][]{password, salt, secret, associated}) {
            le32(four, 0, field.length);
            b.update(four, 0, 4);
            b.update(field, 0, field.length);
        }
        return b.digest();
    }

    /** H': BLAKE2b extended to any output length. */
    static byte[] longHash(byte[] input, int outLen) {
        byte[] prefixed = new byte[4 + input.length];
        le32(prefixed, 0, outLen);
        System.arraycopy(input, 0, prefixed, 4, input.length);
        if (outLen <= 64) {
            Blake2b b = new Blake2b(outLen);
            b.update(prefixed, 0, prefixed.length);
            return b.digest();
        }
        byte[] out = new byte[outLen];
        int r = (outLen + 31) / 32 - 2;
        byte[] v = Blake2b.hash512(prefixed);
        System.arraycopy(v, 0, out, 0, 32);
        for (int i = 1; i < r; i++) {
            v = Blake2b.hash512(v);
            System.arraycopy(v, 0, out, 32 * i, 32);
        }
        int lastLen = outLen - 32 * r;
        Blake2b last = new Blake2b(lastLen);
        last.update(v, 0, v.length);
        System.arraycopy(last.digest(), 0, out, 32 * r, lastLen);
        return out;
    }

    private static void le32(byte[] b, int off, int v) {
        b[off] = (byte) v;
        b[off + 1] = (byte) (v >>> 8);
        b[off + 2] = (byte) (v >>> 16);
        b[off + 3] = (byte) (v >>> 24);
    }

    private static long[] toWords(byte[] b) {
        long[] w = new long[BLOCK_WORDS];
        for (int i = 0; i < BLOCK_WORDS; i++) {
            long v = 0;
            for (int j = 7; j >= 0; j--) {
                v = (v << 8) | (b[8 * i + j] & 0xff);
            }
            w[i] = v;
        }
        return w;
    }

    private static byte[] toBytes(long[] w) {
        byte[] b = new byte[w.length * 8];
        for (int i = 0; i < w.length; i++) {
            for (int j = 0; j < 8; j++) {
                b[8 * i + j] = (byte) (w[i] >>> (8 * j));
            }
        }
        return b;
    }
}
