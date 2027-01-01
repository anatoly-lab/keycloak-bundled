package io.mcpwarp.keycloak.emailcode;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.keycloak.models.AuthenticatorConfigModel;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Unit tests for {@link EmailCodeSettings}: the agreed defaults, and that nonsense values fall
 * back to them instead of weakening a limit.
 */
class EmailCodeSettingsTest {

    private static final int DEFAULT_CODE_LENGTH = EmailCodeSettings.CODE_LENGTH_RANGE.defaultValue();
    private static final EmailCodeSettings DEFAULTS = new EmailCodeSettings(false, DEFAULT_CODE_LENGTH, 300, 5, 10,
            10, 30, 60, "");

    private static EmailCodeSettings from(Map<String, String> config) {
        AuthenticatorConfigModel model = new AuthenticatorConfigModel();
        model.setConfig(config);
        return EmailCodeSettings.from(model);
    }

    @Test
    void from_missingConfig_usesDefaults() {
        assertThat(EmailCodeSettings.from(null)).isEqualTo(DEFAULTS);
        assertThat(EmailCodeSettings.from(new AuthenticatorConfigModel())).isEqualTo(DEFAULTS);
        assertThat(from(Map.of())).isEqualTo(DEFAULTS);
    }

    @Test
    void from_validValues_areUsed() {
        assertThat(from(Map.of(
                "createAccounts", "true",
                "codeLength", " 8 ",
                "codeLifetimeSeconds", "600",
                "maxTries", "3",
                "codesPerDay", "20",
                "failuresPerDay", "7",
                "failuresBeforeLongCodes", "40",
                "resendWaitSeconds", "30",
                "passwordRole", " staff ")))
                .isEqualTo(new EmailCodeSettings(true, 8, 600, 3, 20, 7, 40, 30, "staff"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "abc", "-1", "0", "5.5", "99999", "99999999999999"})
    void from_nonsenseNumbers_fallBackToDefaults(String value) {
        assertThat(from(Map.of(
                "codeLength", value,
                "codeLifetimeSeconds", value,
                "maxTries", value,
                "codesPerDay", value,
                "failuresPerDay", value,
                "failuresBeforeLongCodes", value,
                "resendWaitSeconds", value))).isEqualTo(DEFAULTS);
    }

    @ParameterizedTest
    @ValueSource(ints = {6, 10})
    void from_codeLengthInRange_isUsed(int configured) {
        assertThat(from(Map.of("codeLength", Integer.toString(configured))).codeLength()).isEqualTo(configured);
    }

    @ParameterizedTest
    @ValueSource(ints = {5, 11})
    void from_codeLengthOutOfRange_fallsBack(int configured) {
        assertThat(from(Map.of("codeLength", Integer.toString(configured))).codeLength()).isEqualTo(DEFAULT_CODE_LENGTH);
    }

    @ParameterizedTest
    @ValueSource(strings = {"yes", "1", "on", "false"})
    void from_createAccounts_onlyTrueSwitchesItOn(String value) {
        assertThat(from(Map.of("createAccounts", value)).createAccounts()).isFalse();
    }
}
