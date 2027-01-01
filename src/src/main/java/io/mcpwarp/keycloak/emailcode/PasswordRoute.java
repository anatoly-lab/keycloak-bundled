package io.mcpwarp.keycloak.emailcode;

import jakarta.ws.rs.core.Response;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.FlowStatus;
import org.keycloak.authentication.authenticators.browser.UsernamePasswordForm;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.UserModel;
import org.keycloak.models.credential.PasswordCredentialModel;
import org.keycloak.services.messages.Messages;
import org.keycloak.sessions.AuthenticationSessionModel;

import java.util.Set;

/**
 * Password screen for members of the password login role, built on Keycloak's own password form.
 *
 * <p>It runs inside the email-code execution rather than handing over to a later step of the
 * flow. The execution only succeeds, and the user is only set, after the password is checked, so
 * no flow layout can let someone in on the email alone.
 */
final class PasswordRoute extends UsernamePasswordForm {

    void show(AuthenticationFlowContext context, String email) {
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        // These make Keycloak's password screen show the email with a "restart login" button.
        authSession.setAuthNote(ATTEMPTED_USERNAME, email);
        authSession.setAuthNote(USERNAME_HIDDEN, "true");
        context.challenge(challenge(context, null, null));
    }

    static void leave(AuthenticationFlowContext context) {
        context.getAuthenticationSession().removeAuthNote(ATTEMPTED_USERNAME);
        context.getAuthenticationSession().removeAuthNote(USERNAME_HIDDEN);
    }

    void verify(AuthenticationFlowContext context, UserModel user) {
        if (validatePassword(context, user, context.getHttpRequest().getDecodedFormParameters(), false)) {
            context.setUser(user);
            context.success(PasswordCredentialModel.TYPE);
        } else if (context.getStatus() == FlowStatus.FAILURE_CHALLENGE && context.getRealm().isBruteForceProtected()) {
            // Keycloak reports the failure under this execution's own category, which the
            // brute-force protector ignores, so report it as the password failure it is.
            context.getProtector().failedLogin(context.getRealm(), user, context.getConnection(),
                    context.getUriInfo(), Set.of(PasswordCredentialModel.TYPE));
        }
    }

    @Override
    protected Response createLoginForm(LoginFormsProvider form) {
        return form.createLoginPassword();
    }

    @Override
    protected String getDefaultChallengeMessage(AuthenticationFlowContext context) {
        return Messages.INVALID_PASSWORD;
    }

    /** Same text as a wrong password, so a lockout is not revealed. */
    @Override
    protected String disabledByBruteForceError(String error) {
        return Messages.INVALID_PASSWORD;
    }
}
