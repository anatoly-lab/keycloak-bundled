package io.mcpwarp.keycloak.emailcode;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;

/** Unit tests for {@link EmailAddresses}. */
class EmailAddressesTest {

    @Test
    void normalize_trimsAndLowerCases() {
        assertThat(EmailAddresses.normalize("  Ann.Smith@Example.COM ")).contains("ann.smith@example.com");
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {
            " ", "ann", "ann@", "@example.com", "a b@example.com", "ann@exa mple.com",
            "ann@example.com\r\nBcc: eve@example.com", "ann@example.com,eve@example.com", "ann@example.com\u0000"
    })
    void normalize_malformed_isRejected(String input) {
        assertThat(EmailAddresses.normalize(input)).isEmpty();
    }

    @Test
    void normalize_longerThanAUsernameColumn_isRejected() {
        assertThat(EmailAddresses.normalize("a@" + "b".repeat(250) + ".test")).isEmpty();
    }
}
