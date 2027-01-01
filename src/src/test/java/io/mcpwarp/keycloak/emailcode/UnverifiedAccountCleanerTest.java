package io.mcpwarp.keycloak.emailcode;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.keycloak.credential.CredentialModel;
import org.keycloak.models.ClientModel;
import org.keycloak.models.FederatedIdentityModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SubjectCredentialManager;
import org.keycloak.models.UserConsentModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserProvider;
import org.keycloak.models.UserSessionModel;
import org.keycloak.models.UserSessionProvider;
import org.keycloak.sessions.AuthenticationSessionProvider;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

/**
 * Unit tests for {@link UnverifiedAccountCleaner}. The notices it returns need signed tokens and
 * are covered by the integration test.
 */
@ExtendWith(MockitoExtension.class)
class UnverifiedAccountCleanerTest {

    private static final String CURRENT_ROOT = "root-1";

    @Mock
    private KeycloakSession session;
    @Mock
    private RealmModel realm;
    @Mock
    private ClientModel client;
    @Mock
    private UserModel user;
    @Mock
    private UserProvider users;
    @Mock
    private UserSessionProvider sessions;
    @Mock
    private AuthenticationSessionProvider authSessions;
    @Mock
    private SubjectCredentialManager credentialManager;
    @Mock
    private UserSessionModel currentSession;
    @Mock
    private UserSessionModel otherSession;
    @Mock
    private UserSessionModel offlineSession;

    private final List<ClientModel> consents = new ArrayList<>();
    private final List<String> credentialIds = new ArrayList<>(List.of("password-1", "otp-1"));
    private final List<String> links = new ArrayList<>(List.of("google", "github"));

    @BeforeEach
    void setUp() {
        lenient().when(session.users()).thenReturn(users);
        lenient().when(session.sessions()).thenReturn(sessions);
        lenient().when(session.authenticationSessions()).thenReturn(authSessions);
        lenient().when(user.getId()).thenReturn("a-local-user-id");
        lenient().when(user.credentialManager()).thenReturn(credentialManager);
        lenient().when(credentialManager.getConfiguredUserStorageCredentialTypesStream()).thenAnswer(call -> Stream.empty());
        lenient().when(credentialManager.getStoredCredentialsStream())
                .thenAnswer(call -> credentialIds.stream().map(UnverifiedAccountCleanerTest::credential));
        lenient().when(credentialManager.removeStoredCredentialById(anyString()))
                .thenAnswer(call -> credentialIds.remove(call.<String>getArgument(0)));
        lenient().when(users.getFederatedIdentitiesStream(realm, user))
                .thenAnswer(call -> links.stream().map(alias -> new FederatedIdentityModel(alias, "id", "name")));
        lenient().when(users.removeFederatedIdentity(eq(realm), eq(user), anyString()))
                .thenAnswer(call -> links.remove(call.<String>getArgument(2)));
        consents.add(client);
        lenient().when(client.getId()).thenReturn("client-1");
        lenient().when(users.getConsentsStream(realm, "a-local-user-id"))
                .thenAnswer(call -> consents.stream().map(UserConsentModel::new));
        lenient().when(users.revokeConsentForClient(realm, "a-local-user-id", "client-1"))
                .thenAnswer(call -> consents.remove(client));
        lenient().when(sessions.getUserSessionsStream(realm, user)).thenAnswer(call -> Stream.empty());
        lenient().when(sessions.getOfflineUserSessionsStream(realm, user)).thenAnswer(call -> Stream.empty());
    }

    private static CredentialModel credential(String id) {
        CredentialModel credential = new CredentialModel();
        credential.setId(id);
        return credential;
    }

    private void claim() {
        UnverifiedAccountCleaner cleaner = new UnverifiedAccountCleaner(session, realm, CURRENT_ROOT);
        cleaner.removeAccess(user);
        cleaner.markVerified(user);
    }

    /** So a cleanup whose second pass fails starts over on the next login. */
    @Test
    void removeAccess_leavesTheEmailUnverified() {
        new UnverifiedAccountCleaner(session, realm, CURRENT_ROOT).removeAccess(user);

        assertThat(credentialIds).isEmpty();
        verify(user, never()).setEmailVerified(anyBoolean());
    }

    @Test
    void claim_removesEverythingThenVerifiesTheEmail() {
        claim();

        assertThat(credentialIds).isEmpty();
        assertThat(links).isEmpty();
        assertThat(consents).isEmpty();
        verify(user).removeAttribute(UserModel.EMAIL_PENDING);
        verify(users).setNotBeforeForUser(eq(realm), eq(user), anyInt());
        verify(authSessions).removeRootAuthenticationSessionsByAuthenticatedUser(realm, user, CURRENT_ROOT);
        verify(user).setEmailVerified(true);
        verify(user).removeRequiredAction(UserModel.RequiredAction.VERIFY_EMAIL);
    }

    @Test
    void claim_removesOnlineAndOfflineSessions() {
        lenient().when(otherSession.getId()).thenReturn("root-2");
        lenient().when(offlineSession.getId()).thenReturn("root-3");
        lenient().when(offlineSession.isOffline()).thenReturn(true);
        lenient().when(sessions.getUserSessionsStream(realm, user)).thenAnswer(call -> Stream.of(otherSession));
        lenient().when(sessions.getOfflineUserSessionsStream(realm, user)).thenAnswer(call -> Stream.of(offlineSession));

        claim();

        verify(sessions).removeUserSession(realm, otherSession);
        verify(sessions).removeOfflineUserSession(realm, offlineSession);
    }

    @Test
    void claim_consentThatCannotBeRevoked_isRefused() {
        lenient().when(users.revokeConsentForClient(any(), any(), any())).thenReturn(false);
        assertRefused();
    }

    @Test
    void claim_sessionSharingThisLoginsId_isRemovedWithoutEndingTheLogin() {
        lenient().when(currentSession.getId()).thenReturn(CURRENT_ROOT);
        lenient().when(sessions.getUserSessionsStream(realm, user)).thenAnswer(call -> Stream.of(currentSession));

        claim();

        verify(sessions).removeUserSession(realm, currentSession);
        verify(authSessions, never()).removeRootAuthenticationSession(eq(realm), anyString());
    }

    @Test
    void claim_federatedUser_isRefusedUntouched() {
        lenient().when(user.isFederated()).thenReturn(true);
        assertRefused();
        assertThat(credentialIds).hasSize(2);
    }

    @Test
    void claim_userFromExternalStorage_isRefused() {
        lenient().when(user.getId()).thenReturn("f:ldap-component:ann");
        assertRefused();
    }

    @Test
    void claim_passwordHeldByUserStorage_isRefused() {
        lenient().when(credentialManager.getConfiguredUserStorageCredentialTypesStream())
                .thenAnswer(call -> Stream.of("password"));
        assertRefused();
    }

    @Test
    void claim_credentialThatCannotBeRemoved_isRefused() {
        lenient().when(credentialManager.removeStoredCredentialById(anyString())).thenReturn(false);
        assertRefused();
    }

    @Test
    void claim_linkThatCannotBeRemoved_isRefused() {
        lenient().when(users.removeFederatedIdentity(any(), any(), anyString())).thenReturn(false);
        assertRefused();
    }

    private void assertRefused() {
        assertThatThrownBy(this::claim).isInstanceOf(LoginRefusedException.class);
        verify(user, never()).setEmailVerified(anyBoolean());
    }
}
