package io.mcpwarp.keycloak.emailcode;

import io.mcpwarp.keycloak.emailcode.LogoutNotices.LogoutNotice;
import org.keycloak.common.util.Time;
import org.keycloak.credential.CredentialModel;
import org.keycloak.events.Errors;
import org.keycloak.models.FederatedIdentityModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SubjectCredentialManager;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.storage.StorageId;

import java.util.List;
import java.util.stream.Stream;

/**
 * Hands an account with an unverified email over to the person who just proved they own that
 * email. Whoever typed the address in earlier may be a stranger, so everything that could let
 * them back in must be removed before the email is marked verified: credentials, identity provider
 * links, consents given to clients, online and offline sessions, logins still in progress and a
 * pending email change (its confirmation link stays valid otherwise, action tokens ignore the
 * not-before time).
 *
 * <p>Must run in its own transaction, on an account from {@link UserRows#lockAndReload}: any
 * failure throws, and the rollback leaves the account unverified. It makes no outbound calls;
 * the returned notices are for the caller to send after the commit.
 */
final class UnverifiedAccountCleaner {

    private final KeycloakSession session;
    private final RealmModel realm;
    private final String currentRootSessionId;

    UnverifiedAccountCleaner(KeycloakSession session, RealmModel realm, String currentRootSessionId) {
        this.session = session;
        this.realm = realm;
        this.currentRootSessionId = currentRootSessionId;
    }

    List<LogoutNotice> removeAccess(UserModel user) {
        SubjectCredentialManager credentials = user.credentialManager();
        if (user.isFederated() || !StorageId.isLocalStorage(user.getId())
                || credentials.getConfiguredUserStorageCredentialTypesStream().findAny().isPresent()) {
            throw refused("its credentials are managed outside Keycloak");
        }

        removeCredentials(credentials);
        removeIdentityProviderLinks(user);
        revokeConsents(user);
        user.removeAttribute(UserModel.EMAIL_PENDING);
        return endSessions(user);
    }

    void markVerified(UserModel user) {
        user.setEmailVerified(true);
        user.removeRequiredAction(UserModel.RequiredAction.VERIFY_EMAIL);
    }

    /**
     * Ends every session of the user and every other login in progress, keeping only this login.
     *
     * <p>On re-authentication the session being renewed has the id of this login. It goes too, as
     * its tokens may be a stranger's, and Keycloak then finishes the login with a new session of
     * the same id. Its clients get no notice, because that would end the new session for them.
     */
    private List<LogoutNotice> endSessions(UserModel user) {
        session.users().setNotBeforeForUser(realm, user, Time.currentTime());
        List<UserSessionModel> sessions = Stream.concat(
                session.sessions().getUserSessionsStream(realm, user),
                session.sessions().getOfflineUserSessionsStream(realm, user)).toList();
        List<LogoutNotice> notices = sessions.stream()
                .filter(userSession -> !userSession.getId().equals(currentRootSessionId))
                .flatMap(userSession -> LogoutNotices.prepare(session, userSession).stream())
                .toList();
        sessions.forEach(this::remove);
        session.authenticationSessions()
                .removeRootAuthenticationSessionsByAuthenticatedUser(realm, user, currentRootSessionId);
        return notices;
    }

    private void remove(UserSessionModel userSession) {
        if (userSession.isOffline()) {
            session.sessions().removeOfflineUserSession(realm, userSession);
        } else {
            session.sessions().removeUserSession(realm, userSession);
        }
    }

    private static void removeCredentials(SubjectCredentialManager credentials) {
        List<String> ids = credentials.getStoredCredentialsStream().map(CredentialModel::getId).toList();
        ids.forEach(credentials::removeStoredCredentialById);
        if (credentials.getStoredCredentialsStream().findAny().isPresent()) {
            throw refused("a stored credential could not be removed");
        }
    }

    private void removeIdentityProviderLinks(UserModel user) {
        List<String> providers = session.users().getFederatedIdentitiesStream(realm, user)
                .map(FederatedIdentityModel::getIdentityProvider).toList();
        providers.forEach(provider -> session.users().removeFederatedIdentity(realm, user, provider));
        if (session.users().getFederatedIdentitiesStream(realm, user).findAny().isPresent()) {
            throw refused("an identity provider link could not be removed");
        }
    }

    private void revokeConsents(UserModel user) {
        List<String> clients = session.users().getConsentsStream(realm, user.getId())
                .map(consent -> consent.getClient().getId()).toList();
        clients.forEach(client -> session.users().revokeConsentForClient(realm, user.getId(), client));
        if (session.users().getConsentsStream(realm, user.getId()).findAny().isPresent()) {
            throw refused("a consent could not be revoked");
        }
    }

    private static CleanupRefusedException refused(String reason) {
        return new CleanupRefusedException("Unverified account cannot be claimed: " + reason);
    }

    /** Something a stranger may have left on the account cannot be removed. */
    static final class CleanupRefusedException extends LoginRefusedException {

        private CleanupRefusedException(String message) {
            super(Errors.NOT_ALLOWED, message);
        }
    }
}
