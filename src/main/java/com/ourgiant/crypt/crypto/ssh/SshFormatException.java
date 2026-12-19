package com.ourgiant.crypt.crypto.ssh;

/** Input that isn't a well-formed SSH key, or uses a feature this tool doesn't handle. The message is shown to the user. */
public class SshFormatException extends RuntimeException {

    public SshFormatException(String message) {
        super(message);
    }

    public SshFormatException(String message, Throwable cause) {
        super(message, cause);
    }
}
