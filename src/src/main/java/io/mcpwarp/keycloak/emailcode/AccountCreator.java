package io.mcpwarp.keycloak.emailcode;

import org.keycloak.events.Errors;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.UserModel;
import org.keycloak.userprofile.UserProfile;
import org.keycloak.userprofile.UserProfileContext;
import org.keycloak.userprofile.UserProfileProvider;
import org.keycloak.userprofile.ValidationException;

import java.util.List;
import java.util.Map;

/**
 * Creates the account for a verified email the way Keycloak's registration form does, so the
 * realm's default roles, groups and required actions apply. The username is the email.
 */
final class AccountCreator {

    private AccountCreator() {
    }

    static UserModel create(KeycloakSession session, String email) {
        UserProfile profile = session.getProvider(UserProfileProvider.class).create(
                UserProfileContext.REGISTRATION,
                Map.of(UserModel.USERNAME, List.of(email), UserModel.EMAIL, List.of(email)));
        try {
            profile.validate();
        } catch (ValidationException e) {
            // Other missing attributes, such as a name, are asked for by Keycloak's Verify Profile action.
            if (e.isAttributeOnError(UserModel.USERNAME, UserModel.EMAIL)) {
                throw new LoginRefusedException(Errors.INVALID_REGISTRATION,
                        "The realm's user profile rejects this email as an account");
            }
        }
        UserModel user = profile.create(false);
        if (!email.equalsIgnoreCase(user.getEmail())) {
            // The user profile can make the email admin-only, which drops it silently.
            user.setEmail(email);
        }
        user.setEnabled(true);
        user.setEmailVerified(true);
        user.removeRequiredAction(UserModel.RequiredAction.VERIFY_EMAIL);
        return user;
    }
}
