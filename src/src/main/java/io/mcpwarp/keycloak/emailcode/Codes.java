package io.mcpwarp.keycloak.emailcode;

import org.keycloak.common.util.SecretGenerator;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/**
 * Creates and checks numeric codes. The hash covers a random code id and the email, so a stored
 * hash is useless for any other login. With this few digits the hash only keeps codes out of
 * plain sight in the session store; the limits in {@link CodeLimiter} are what stop guessing.
 */
final class Codes {

    private static final int ID_LENGTH = 32;

    private Codes() {
    }

    static String newCode(int length) {
        return SecretGenerator.getInstance().randomString(length, SecretGenerator.DIGITS);
    }

    /** Whether the text can be a code at all, of any length an admin can configure. */
    static boolean isWellFormed(String text) {
        return text.length() >= EmailCodeSettings.CODE_LENGTH_RANGE.min()
                && text.length() <= EmailCodeSettings.CODE_LENGTH_RANGE.max()
                && text.chars().allMatch(c -> c >= '0' && c <= '9');
    }

    static String newId() {
        return SecretGenerator.getInstance().randomString(ID_LENGTH);
    }

    static String hash(String codeId, String email, String code) {
        return sha256(codeId + '\n' + email + '\n' + code);
    }

    static boolean matches(String expectedHash, String codeId, String email, String code) {
        return MessageDigest.isEqual(
                expectedHash.getBytes(StandardCharsets.US_ASCII),
                hash(codeId, email, code).getBytes(StandardCharsets.US_ASCII));
    }

    static String sha256(String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required by the Java platform", e);
        }
    }
}
