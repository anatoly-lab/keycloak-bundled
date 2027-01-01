package io.mcpwarp.keycloak.emailcode;

import io.mcpwarp.keycloak.emailcode.EmailCodeSettings.IntRange;
import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel.Requirement;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

import java.util.List;

/**
 * Factory for {@link EmailCodeAuthenticator}. Does nothing until an admin adds the
 * authenticator to a flow.
 */
public class EmailCodeAuthenticatorFactory implements AuthenticatorFactory {

    public static final String PROVIDER_ID = "email-code-authenticator";

    /**
     * Own category on purpose. Keycloak's brute-force protector ignores categories it does not
     * know but counts a {@code null} one, and counting wrong codes as {@code otp} could lock an
     * account permanently. {@link CodeLimiter} limits codes instead.
     */
    static final String REFERENCE_CATEGORY = "email-code";

    private static final Authenticator SINGLETON = new EmailCodeAuthenticator();
    private static final Requirement[] REQUIREMENT_CHOICES = {
            Requirement.REQUIRED, Requirement.ALTERNATIVE, Requirement.DISABLED
    };

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String getDisplayType() {
        return "Email Code Login";
    }

    @Override
    public String getHelpText() {
        return "Asks for an email address and logs the user in with a one-time code sent to it.";
    }

    @Override
    public String getReferenceCategory() {
        return REFERENCE_CATEGORY;
    }

    @Override
    public Authenticator create(KeycloakSession session) {
        return SINGLETON;
    }

    @Override
    public Requirement[] getRequirementChoices() {
        return REQUIREMENT_CHOICES;
    }

    @Override
    public boolean isUserSetupAllowed() {
        return false;
    }

    @Override
    public boolean isConfigurable() {
        return true;
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return List.of(
                new ProviderConfigProperty(EmailCodeSettings.CREATE_ACCOUNTS, "Create accounts",
                        "Create an account when a code sent to an unknown email is verified. Independent of the "
                                + "realm's \"User registration\" switch, which only controls the sign-up form.",
                        ProviderConfigProperty.BOOLEAN_TYPE, "false"),
                number(EmailCodeSettings.CODE_LENGTH, "Code length", "Digits per code.",
                        EmailCodeSettings.CODE_LENGTH_RANGE),
                number(EmailCodeSettings.CODE_LIFETIME_SECONDS, "Code lifetime (seconds)",
                        "How long a code can be used.", EmailCodeSettings.CODE_LIFETIME_RANGE),
                number(EmailCodeSettings.MAX_TRIES, "Tries per code", "Wrong guesses allowed before a code stops working.",
                        EmailCodeSettings.MAX_TRIES_RANGE),
                number(EmailCodeSettings.CODES_PER_DAY, "Codes per email per day",
                        "Codes one email can request in any 24 hours.", EmailCodeSettings.CODES_PER_DAY_RANGE),
                number(EmailCodeSettings.FAILURES_PER_DAY, "Wrong guesses per email per day",
                        "Wrong guesses for one email in any 24 hours, across all its codes and logins. When it is "
                                + "reached, the email gets no new codes and its current ones stop working. A login does "
                                + "not reset it.",
                        EmailCodeSettings.FAILURES_PER_DAY_RANGE),
                number(EmailCodeSettings.FAILURES_BEFORE_LONG_CODES, "Wrong guesses before longer codes",
                        "Wrong guesses for one email in any 30 days after which its codes have 10 digits. A login does "
                                + "not reset it.",
                        EmailCodeSettings.FAILURES_BEFORE_LONG_CODES_RANGE),
                number(EmailCodeSettings.RESEND_WAIT_SECONDS, "Resend wait (seconds)",
                        "Minimum time between two codes for the same email.", EmailCodeSettings.RESEND_WAIT_RANGE),
                new ProviderConfigProperty(EmailCodeSettings.PASSWORD_ROLE, "Password login role",
                        "Users with this role, directly or through a group or composite role, log in with their "
                                + "password and never get a code. If the role does not exist, email login is refused for "
                                + "everybody. Leave empty to turn this off.",
                        ProviderConfigProperty.ROLE_TYPE, null));
    }

    private static ProviderConfigProperty number(String name, String label, String help, IntRange range) {
        return new ProviderConfigProperty(name, label,
                help + " From " + range.min() + " to " + range.max() + "; anything else means the default of "
                        + range.defaultValue() + ".",
                ProviderConfigProperty.STRING_TYPE, Integer.toString(range.defaultValue()));
    }

    @Override
    public void init(Config.Scope config) {
        // no server-level options
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        // nothing to prepare
    }

    @Override
    public void close() {
        // nothing to release
    }
}
