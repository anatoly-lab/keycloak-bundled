package io.mcpwarp.keycloak.emailcode;

import jakarta.ws.rs.core.Response;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.FormMessage;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;

/**
 * Renders the email and code screens. Neither screen depends on whether the email is known.
 */
final class EmailCodeScreens {

    static final String EMAIL_FIELD = "email";
    static final String CODE_FIELD = "code";
    static final String RESEND_FIELD = "resend";
    static final String CHANGE_EMAIL_FIELD = "changeEmail";

    private static final String EMAIL_TEMPLATE = "email-code-email.ftl";
    private static final String CODE_TEMPLATE = "email-code-code.ftl";

    private EmailCodeScreens() {
    }

    /** @param prefill what the visitor typed, or {@code null} to start from the login hint */
    static Response email(AuthenticationFlowContext context, String prefill, FormMessage error) {
        UserModel knownUser = context.getUser();
        String value = prefill != null ? prefill
                : context.getAuthenticationSession().getClientNote(OIDCLoginProtocol.LOGIN_HINT_PARAM);
        LoginFormsProvider form = context.form().setAttribute("emailCodeEmail", value == null ? "" : value);
        if (knownUser != null) {
            // An earlier step already fixed the user (re-authentication), so there is nothing to type.
            form.setAttribute("emailCodeFixedEmail", true);
        }
        return withError(form, error).createForm(EMAIL_TEMPLATE);
    }

    static Response code(AuthenticationFlowContext context, String email, FormMessage error) {
        return withError(context.form().setAttribute("emailCodeEmail", email), error).createForm(CODE_TEMPLATE);
    }

    /** Not an error: the login that used the code may well have succeeded. */
    static Response codeUsed(AuthenticationFlowContext context, String email) {
        return context.form().setAttribute("emailCodeEmail", email).setInfo("emailCodeUsed").createForm(CODE_TEMPLATE);
    }

    /** For a refusal the visitor cannot do anything about on one of the other screens. */
    static Response refused(AuthenticationFlowContext context) {
        return context.form().setError("emailCodeRefused").createErrorPage(Response.Status.FORBIDDEN);
    }

    /** Keycloak answers 400 for a misconfigured flow too, and keeps 500 for faults of the server. */
    static Response misconfigured(AuthenticationFlowContext context) {
        return context.form().setError("emailCodeMisconfigured").createErrorPage(Response.Status.BAD_REQUEST);
    }

    private static LoginFormsProvider withError(LoginFormsProvider form, FormMessage error) {
        return error == null ? form : form.addError(error);
    }
}
