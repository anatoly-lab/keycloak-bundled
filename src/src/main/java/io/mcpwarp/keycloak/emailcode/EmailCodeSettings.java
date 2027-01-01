package io.mcpwarp.keycloak.emailcode;

import org.jboss.logging.Logger;
import org.keycloak.models.AuthenticatorConfigModel;

import java.util.Map;

/**
 * Validated per-execution settings. A missing, unparseable or out-of-range number falls back to
 * its default, so a bad config can never switch a limit off.
 *
 * @param createAccounts          whether a verified code for an unknown email creates an account
 * @param codeLength              digits per code
 * @param codeLifetimeSeconds     how long a code can be used
 * @param maxTries                guesses allowed per code
 * @param codesPerDay             codes per email in any 24 hours
 * @param failuresPerDay          wrong guesses per email in any 24 hours, across all its codes
 * @param failuresBeforeLongCodes wrong guesses per email in any 30 days before its codes get longer
 * @param resendWaitSeconds       minimum time between two codes for one email
 * @param passwordRole            role whose members use their password instead, empty when off
 */
record EmailCodeSettings(boolean createAccounts, int codeLength, int codeLifetimeSeconds, int maxTries,
                         int codesPerDay, int failuresPerDay, int failuresBeforeLongCodes,
                         int resendWaitSeconds, String passwordRole) {

    static final String CREATE_ACCOUNTS = "createAccounts";
    static final String CODE_LENGTH = "codeLength";
    static final String CODE_LIFETIME_SECONDS = "codeLifetimeSeconds";
    static final String MAX_TRIES = "maxTries";
    static final String CODES_PER_DAY = "codesPerDay";
    static final String FAILURES_PER_DAY = "failuresPerDay";
    static final String FAILURES_BEFORE_LONG_CODES = "failuresBeforeLongCodes";
    static final String RESEND_WAIT_SECONDS = "resendWaitSeconds";
    static final String PASSWORD_ROLE = "passwordRole";

    static final IntRange CODE_LENGTH_RANGE = new IntRange(6, 6, 10);
    static final IntRange CODE_LIFETIME_RANGE = new IntRange(300, 30, 3600);
    static final IntRange MAX_TRIES_RANGE = new IntRange(5, 1, 10);
    static final IntRange CODES_PER_DAY_RANGE = new IntRange(10, 1, 100);
    static final IntRange FAILURES_PER_DAY_RANGE = new IntRange(10, 1, 100);
    static final IntRange FAILURES_BEFORE_LONG_CODES_RANGE = new IntRange(30, 1, 100);
    static final IntRange RESEND_WAIT_RANGE = new IntRange(60, 1, 3600);

    private static final Logger LOG = Logger.getLogger(EmailCodeSettings.class);

    /** Default and inclusive bounds of a numeric setting. */
    record IntRange(int defaultValue, int min, int max) {
    }

    static EmailCodeSettings from(AuthenticatorConfigModel model) {
        Map<String, String> config = model == null || model.getConfig() == null ? Map.of() : model.getConfig();
        return new EmailCodeSettings(
                Boolean.parseBoolean(trimmed(config, CREATE_ACCOUNTS)),
                number(config, CODE_LENGTH, CODE_LENGTH_RANGE),
                number(config, CODE_LIFETIME_SECONDS, CODE_LIFETIME_RANGE),
                number(config, MAX_TRIES, MAX_TRIES_RANGE),
                number(config, CODES_PER_DAY, CODES_PER_DAY_RANGE),
                number(config, FAILURES_PER_DAY, FAILURES_PER_DAY_RANGE),
                number(config, FAILURES_BEFORE_LONG_CODES, FAILURES_BEFORE_LONG_CODES_RANGE),
                number(config, RESEND_WAIT_SECONDS, RESEND_WAIT_RANGE),
                trimmed(config, PASSWORD_ROLE));
    }

    private static int number(Map<String, String> config, String name, IntRange range) {
        String value = trimmed(config, name);
        if (value.isEmpty()) {
            return range.defaultValue();
        }
        try {
            int parsed = Integer.parseInt(value);
            if (parsed >= range.min() && parsed <= range.max()) {
                return parsed;
            }
        } catch (NumberFormatException e) {
            // reported below together with out-of-range values
        }
        LOG.warnf("Email code setting %s must be a number from %d to %d, using the default %d",
                name, range.min(), range.max(), range.defaultValue());
        return range.defaultValue();
    }

    private static String trimmed(Map<String, String> config, String name) {
        String value = config.get(name);
        return value == null ? "" : value.trim();
    }
}
