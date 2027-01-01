package io.mcpwarp.keycloak.emailcode;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.keycloak.cache.AlternativeLookupProvider;
import org.keycloak.events.Errors;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RoleModel;
import org.keycloak.models.UserModel;
import org.keycloak.services.managers.BruteForceProtector;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.lenient;

/** Unit tests for {@link AccountPolicy}: who gets the password screen and who may use a code. */
@ExtendWith(MockitoExtension.class)
class AccountPolicyTest {

    private static final String EMAIL = "ann@example.com";
    private static final String ROLE = "staff";

    @Mock
    private KeycloakSession session;
    @Mock
    private RealmModel realm;
    @Mock
    private UserModel user;
    @Mock
    private RoleModel role;
    @Mock
    private AlternativeLookupProvider roleLookup;
    @Mock
    private BruteForceProtector protector;

    @BeforeEach
    void setUp() {
        lenient().when(user.getEmail()).thenReturn("Ann@Example.com");
        lenient().when(user.isEnabled()).thenReturn(true);
        lenient().when(user.hasRole(role)).thenReturn(true);
        lenient().when(realm.getRole(ROLE)).thenReturn(role);
        lenient().when(session.getProvider(AlternativeLookupProvider.class)).thenReturn(roleLookup);
        lenient().when(session.getProvider(BruteForceProtector.class)).thenReturn(protector);
    }

    private boolean usesPassword(String roleName) {
        return AccountPolicy.usesPassword(session, realm, user, EMAIL, roleName);
    }

    @Test
    void usesPassword_onlyForEnabledRoleHolders() {
        assertThat(usesPassword(ROLE)).isTrue();

        lenient().when(user.hasRole(role)).thenReturn(false);
        assertThat(usesPassword(ROLE)).isFalse();

        lenient().when(user.hasRole(role)).thenReturn(true);
        lenient().when(user.isEnabled()).thenReturn(false);
        assertThat(usesPassword(ROLE)).isFalse();
    }

    @Test
    void usesPassword_roleOff_isFalse() {
        assertThat(usesPassword("")).isFalse();
    }

    @Test
    void usesPassword_missingRole_isRefused() {
        assertThatThrownBy(() -> usesPassword("does-not-exist"))
                .isInstanceOfSatisfying(LoginRefusedException.class,
                        e -> assertThat(e.eventError()).isEqualTo(Errors.INVALID_CONFIG));
    }

    @Test
    void usesPassword_clientRoleFromThePicker_isResolved() {
        lenient().when(roleLookup.lookupRoleFromString(realm, "app.staff")).thenReturn(role);
        assertThat(usesPassword("app.staff")).isTrue();
    }

    @Test
    void codeLoginRefusal_namesTheReason() {
        assertThat(AccountPolicy.codeLoginRefusal(session, realm, user, EMAIL)).isEmpty();

        lenient().when(realm.isBruteForceProtected()).thenReturn(true);
        lenient().when(protector.isTemporarilyDisabled(session, realm, user)).thenReturn(true);
        assertThat(AccountPolicy.codeLoginRefusal(session, realm, user, EMAIL)).contains(Errors.USER_TEMPORARILY_DISABLED);

        lenient().when(user.isEnabled()).thenReturn(false);
        assertThat(AccountPolicy.codeLoginRefusal(session, realm, user, EMAIL)).contains(Errors.USER_DISABLED);
    }

    @Test
    void codeLoginRefusal_serviceAccountOrOtherEmail_isTreatedAsUnknown() {
        assertThat(AccountPolicy.codeLoginRefusal(session, realm, user, "eve@example.com")).contains(Errors.USER_NOT_FOUND);

        lenient().when(user.getServiceAccountClientLink()).thenReturn("client-1");
        assertThat(AccountPolicy.codeLoginRefusal(session, realm, user, EMAIL)).contains(Errors.USER_NOT_FOUND);
    }
}
