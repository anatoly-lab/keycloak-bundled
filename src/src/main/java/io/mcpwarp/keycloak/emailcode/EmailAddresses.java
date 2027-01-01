package io.mcpwarp.keycloak.emailcode;

import org.keycloak.services.validation.Validation;

import java.util.Locale;
import java.util.Optional;

/**
 * Turns user input into the one spelling used for lookups, limits, mail and new accounts.
 * Lower-casing matches what Keycloak does when it stores and looks up emails.
 */
final class EmailAddresses {

    private EmailAddresses() {
    }

    static Optional<String> normalize(String input) {
        if (input == null) {
            return Optional.empty();
        }
        String email = input.strip().toLowerCase(Locale.ROOT);
        if (email.isEmpty()
                || email.length() > Validation.MAX_USERNAME_LENGTH
                || email.chars().anyMatch(c -> Character.isISOControl(c) || Character.isWhitespace(c))
                || !Validation.isEmailValid(email)) {
            return Optional.empty();
        }
        return Optional.of(email);
    }
}
