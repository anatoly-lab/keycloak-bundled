package io.mcpwarp.keycloak.emailcode;

import org.keycloak.authentication.authenticators.util.AuthenticatorUtils;
import org.keycloak.events.Errors;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RoleModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.services.managers.BruteForceProtector;

import java.util.Optional;

/**
 * Decides which of the two routes an existing account may use.
 */
final class AccountPolicy {

    private AccountPolicy() {
    }

    /**
     * Whether the account logs in with its password and never with a code.
     *
     * @throws LoginRefusedException when the role does not exist, because then nobody can tell
     *                               which accounts must not get a code
     */
    static boolean usesPassword(KeycloakSession session, RealmModel realm, UserModel user, String email, String roleName) {
        if (roleName.isEmpty() || !user.isEnabled() || !owns(user, email)) {
            return false;
        }
        RoleModel role = findRole(session, realm, roleName).orElseThrow(() ->
                new LoginRefusedException(Errors.INVALID_CONFIG, "The password login role does not exist"));
        return user.hasRole(role);
    }

    static Optional<RoleModel> findRole(KeycloakSession session, RealmModel realm, String roleName) {
        RoleModel role = realm.getRole(roleName);
        // The admin console's role picker stores client roles as "client-id.role".
        return Optional.ofNullable(role != null ? role : KeycloakModelUtils.getRoleFromString(session, realm, roleName));
    }

    /**
     * Why the account may not log in with a code.
     *
     * @return a Keycloak event error, or empty when a code login is allowed
     */
    static Optional<String> codeLoginRefusal(KeycloakSession session, RealmModel realm, UserModel user, String email) {
        if (!owns(user, email)) {
            return Optional.of(Errors.USER_NOT_FOUND);
        }
        if (!user.isEnabled()) {
            return Optional.of(Errors.USER_DISABLED);
        }
        return Optional.ofNullable(AuthenticatorUtils.getDisabledByBruteForceEventError(
                session.getProvider(BruteForceProtector.class), session, realm, user));
    }

    private static boolean owns(UserModel user, String email) {
        return email.equalsIgnoreCase(user.getEmail()) && user.getServiceAccountClientLink() == null;
    }
}
