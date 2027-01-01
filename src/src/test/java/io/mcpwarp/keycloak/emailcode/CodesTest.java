package io.mcpwarp.keycloak.emailcode;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;

/** Unit tests for {@link Codes}. */
class CodesTest {

    private static final String EMAIL = "ann@example.com";

    @ParameterizedTest
    @ValueSource(ints = {6, 8, 10})
    void newCode_hasTheRequestedNumberOfDigits(int length) {
        assertThat(Codes.newCode(length)).matches("[0-9]{" + length + "}");
        assertThat(Codes.isWellFormed(Codes.newCode(length))).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "12345", "12345678901", "12345a", "١٢٣٤٥٦"})
    void isWellFormed_otherText_isFalse(String text) {
        assertThat(Codes.isWellFormed(text)).isFalse();
    }

    @Test
    void matches_onlyTheSameCodeIdAndEmail() {
        String hash = Codes.hash("id-1", EMAIL, "123456");

        assertThat(hash).doesNotContain("123456");
        assertThat(Codes.matches(hash, "id-1", EMAIL, "123456")).isTrue();
        assertThat(Codes.matches(hash, "id-1", EMAIL, "123457")).isFalse();
        assertThat(Codes.matches(hash, "id-2", EMAIL, "123456")).isFalse();
        assertThat(Codes.matches(hash, "id-1", "eve@example.com", "123456")).isFalse();
    }

    @Test
    void codeMail_toString_hidesTheCode() {
        var mail = new CodeMailRenderer.CodeMail(EMAIL, "Your sign-in code", "123456", "<b>123456</b>");
        assertThat(mail.toString()).doesNotContain("123456");
    }
}
