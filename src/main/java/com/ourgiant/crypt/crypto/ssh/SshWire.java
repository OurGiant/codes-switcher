package com.ourgiant.crypt.crypto.ssh;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** The SSH wire encoding (RFC 4251 §5): uint32, string and mpint, read and written big-endian. */
public final class SshWire {

    private SshWire() {
    }

    /** Builds a byte sequence field by field. */
    public static final class Writer {
        private final ByteArrayOutputStream out = new ByteArrayOutputStream();

        public Writer uint32(int v) {
            out.write(v >>> 24);
            out.write(v >>> 16);
            out.write(v >>> 8);
            out.write(v);
            return this;
        }

        public Writer string(byte[] b) {
            uint32(b.length);
            out.writeBytes(b);
            return this;
        }

        public Writer string(String s) {
            return string(s.getBytes(StandardCharsets.UTF_8));
        }

        /** A non-negative integer, two's complement with a leading zero byte when the top bit is set. */
        public Writer mpint(BigInteger v) {
            return string(v.signum() == 0 ? new byte[0] : v.toByteArray());
        }

        public Writer raw(byte[] b) {
            out.writeBytes(b);
            return this;
        }

        public int size() {
            return out.size();
        }

        public byte[] toByteArray() {
            return out.toByteArray();
        }
    }

    /** Reads fields in order; any overrun is reported as {@link SshFormatException}. */
    public static final class Reader {
        private final byte[] data;
        private int pos;

        public Reader(byte[] data) {
            this.data = data;
        }

        public int uint32() {
            need(4);
            int v = ((data[pos] & 0xff) << 24) | ((data[pos + 1] & 0xff) << 16) | ((data[pos + 2] & 0xff) << 8) | (data[pos + 3] & 0xff);
            pos += 4;
            return v;
        }

        public long uint64() {
            long hi = uint32() & 0xffffffffL;
            return (hi << 32) | (uint32() & 0xffffffffL);
        }

        public byte[] string() {
            int len = uint32();
            if (len < 0) {
                throw new SshFormatException("Field length out of range");
            }
            return bytes(len);
        }

        public String utf8() {
            return new String(string(), StandardCharsets.UTF_8);
        }

        public BigInteger mpint() {
            byte[] b = string();
            return b.length == 0 ? BigInteger.ZERO : new BigInteger(b);
        }

        public byte[] bytes(int len) {
            need(len);
            byte[] b = Arrays.copyOfRange(data, pos, pos + len);
            pos += len;
            return b;
        }

        public int position() {
            return pos;
        }

        public int remaining() {
            return data.length - pos;
        }

        public byte[] rest() {
            return bytes(remaining());
        }

        private void need(int n) {
            if (n < 0 || data.length - pos < n) {
                throw new SshFormatException("Key data ends early (truncated or not an SSH key)");
            }
        }
    }
}
