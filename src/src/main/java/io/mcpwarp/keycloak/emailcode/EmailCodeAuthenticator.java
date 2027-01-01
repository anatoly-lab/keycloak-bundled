package io.mcpwarp.keycloak.emailcode;

import io.mcpwarp.keycloak.emailcode.AccountResolver.Outcome;
import io.mcpwarp.keycloak.emailcode.AccountResolver.ResolvedAccount;
import io.mcpwarp.keycloak.emailcode.CodeLimiter.Guess;
import io.mcpwarp.keycloak.emailcode.CodeLimiter.GuessStatus;
import io.mcpwarp.keycloak.emailcode.CodeLimiter.SendStatus;
import io.mcpwarp.keycloak.emailcode.CodeMailRenderer.CodeMail;
import io.mcpwarp.keycloak.emailcode.LoginState.PendingCode;
import io.mcpwarp.keycloak.emailcode.LoginState.Stage;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.MultivaluedMap;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.authenticators.browser.AbstractUsernameFormAuthenticator;
import org.keycloak.authentication.authenticators.resetcred.ResetCredentialChooseUser;
import org.keycloak.common.util.Time;
import org.keycloak.email.EmailException;
import org.keycloak.events.Details;
import org.keycloak.events.Errors;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventType;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ModelDuplicateException;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.FormMessage;
import org.keycloak.sessions.AuthenticationSessionModel;

import java.util.Optional;

/**
 * Passwordless login: one screen asks for an email, the next for the code sent to it.
 *
 * <p>Known, unknown, disabled and locked emails all get the same screens; only an email that may
 * actually log in is sent a mail. The user is set on the login only after the code, or on the
 * {@link PasswordRoute} the password, has been verified.
 */
public class EmailCodeAuthenticator implements Authenticator {

    private static final Logger LOG = Logger.getLogger(EmailCodeAuthenticator.class);
    private static final String REGISTER_METHOD = "email-code";

    private final PasswordRoute passwordRoute = new PasswordRoute();

    /** Also called when the visitor reloads the page, so it shows the current screen and never sends. */
    @Override
    public void authenticate(AuthenticationFlowContext context) {
        EmailCodeSettings settings = EmailCodeSettings.from(context.getAuthenticatorConfig());
        LoginState state = state(context);
        if (cannotContinue(context, settings, state)) {
            return;
        }
        switch (state.stage()) {
            case EMAIL -> showEmail(context, null, null);
            case CODE -> {
                // Keycloak answers most double submits by sending the browser here.
                if (limiter(context, settings, state.email()).isUsed(state.code().id())) {
                    throw codeAlreadyUsed(context, state);
                }
                showCode(context, state, null);
            }
            case PASSWORD -> passwordRoute.show(context, state.email());
        }
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        EmailCodeSettings settings = EmailCodeSettings.from(context.getAuthenticatorConfig());
        LoginState state = state(context);
        if (cannotContinue(context, settings, state)) {
            return;
        }
        MultivaluedMap<String, String> form = context.getHttpRequest().getDecodedFormParameters();

        if (form.containsKey(EmailCodeScreens.EMAIL_FIELD)) {
            submitEmail(context, settings, state, form.getFirst(EmailCodeScreens.EMAIL_FIELD));
        } else if (form.containsKey(EmailCodeScreens.CHANGE_EMAIL_FIELD) || state.stage() == Stage.EMAIL) {
            startOver(context, state, null);
        } else if (state.stage() == Stage.PASSWORD) {
            submitPassword(context, settings, state);
        } else if (form.containsKey(EmailCodeScreens.RESEND_FIELD)) {
            sendCode(context, settings, state, state.email());
        } else {
            submitCode(context, settings, state, form.getFirst(EmailCodeScreens.CODE_FIELD));
        }
    }

    /** Runs the checks both entry points share. When it returns {@code true}, the response is already set. */
    private boolean cannotContinue(AuthenticationFlowContext context, EmailCodeSettings settings, LoginState state) {
        return refuseUnsafeRealm(context, settings)
                || restartAfterResetCredentials(context, state)
                || refuseUserWithoutEmail(context);
    }

    /**
     * Keycloak's reset-credentials page sets the user before anything is proven, but only when
     * the account exists. Like Keycloak's own login form, start afresh when the visitor comes
     * back from there. An unknown account only leaves its name behind, so start afresh then too,
     * or the two would see different screens.
     */
    private boolean restartAfterResetCredentials(AuthenticationFlowContext context, LoginState state) {
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        if ("true".equals(authSession.getAuthNote(ResetCredentialChooseUser.RESET_CREDENTIAL_USER_CHOSEN))) {
            context.resetFlow();
            return true;
        }
        String attempted = authSession.getAuthNote(AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME);
        boolean setByPasswordRoute = state.stage() == Stage.PASSWORD && state.email().equals(attempted);
        if (attempted != null && !setByPasswordRoute && context.getUser() == null) {
            PasswordRoute.leave(context);
            startOver(context, state, null);
            return true;
        }
        return false;
    }

    private static boolean refuseUserWithoutEmail(AuthenticationFlowContext context) {
        UserModel user = context.getUser();
        if (user == null || EmailAddresses.normalize(user.getEmail()).isPresent()) {
            return false;
        }
        context.getEvent().user(user).error(Errors.INVALID_EMAIL);
        context.failure(AuthenticationFlowError.INVALID_USER, EmailCodeScreens.refused(context));
        return true;
    }

    private void submitEmail(AuthenticationFlowContext context, EmailCodeSettings settings, LoginState state, String input) {
        UserModel knownUser = context.getUser();
        if (knownUser != null && input != null && !input.isBlank()
                && !EmailAddresses.normalize(input).equals(EmailAddresses.normalize(knownUser.getEmail()))) {
            context.getEvent().user(knownUser).error(Errors.DIFFERENT_USER_AUTHENTICATING);
            startOver(context, state, new FormMessage("emailCodeRefused"));
            return;
        }
        String typed = knownUser == null ? input : knownUser.getEmail();
        Optional<String> normalized = EmailAddresses.normalize(typed);
        if (normalized.isEmpty()) {
            context.getEvent().error(Errors.INVALID_EMAIL);
            showEmail(context, typed, new FormMessage(EmailCodeScreens.EMAIL_FIELD, "emailCodeInvalidEmail"));
            return;
        }
        if (state.stage() == Stage.PASSWORD) {
            startOver(context, state);
        }

        String email = normalized.get();
        UserModel user = findUser(context, email);
        if (user != null && AccountPolicy.usesPassword(
                context.getSession(), context.getRealm(), user, email, settings.passwordRole())) {
            state.waitForPassword(email);
            passwordRoute.show(context, email);
            return;
        }
        sendCode(context, settings, state, email);
    }

    private void submitPassword(AuthenticationFlowContext context, EmailCodeSettings settings, LoginState state) {
        UserModel user = findUser(context, state.email());
        if (user == null || !AccountPolicy.usesPassword(
                context.getSession(), context.getRealm(), user, state.email(), settings.passwordRole())) {
            context.getEvent().error(Errors.NOT_ALLOWED);
            startOver(context, state, new FormMessage("emailCodeRefused"));
            return;
        }
        passwordRoute.verify(context, user);
    }

    private void sendCode(AuthenticationFlowContext context, EmailCodeSettings settings, LoginState state, String email) {
        KeycloakSession session = context.getSession();
        RealmModel realm = context.getRealm();
        if (!CodeMailSender.isConfigured(realm)) {
            LOG.warnf("Realm %s has no SMTP settings, email codes cannot be sent", realm.getName());
            context.getEvent().error(Errors.EMAIL_SEND_FAILED);
            showSendProblem(context, state, email, new FormMessage("emailCodeSendFailed"));
            return;
        }

        CodeLimiter limiter = limiter(context, settings, email);
        SendStatus status = limiter.claimSend();
        if (status != SendStatus.ALLOWED) {
            context.getEvent().detail(Details.EMAIL, email).error(Errors.SLOW_DOWN);
            showSendProblem(context, state, email, status == SendStatus.WAIT
                    ? new FormMessage("emailCodeWait", settings.resendWaitSeconds())
                    : new FormMessage("emailCodeDailyLimit"));
            return;
        }

        String codeId = Codes.newId();
        int digits = limiter.codeDigits();
        String code = Codes.newCode(digits);
        CodeMail mail;
        try {
            mail = new CodeMailRenderer(session, realm).render(email, code, settings.codeLifetimeSeconds());
        } catch (EmailException e) {
            LOG.errorf(e, "Could not render the email code mail in realm %s", realm.getName());
            context.getEvent().error(Errors.EMAIL_SEND_FAILED);
            showSendProblem(context, state, email, new FormMessage("emailCodeSendFailed"));
            return;
        }

        boolean mayLogIn = mayLogInWithCode(context, settings, email);
        long expiresAt = (long) Time.currentTime() + settings.codeLifetimeSeconds();
        state.waitForCode(email, new PendingCode(codeId, Codes.hash(codeId, email, code), digits, expiresAt, mayLogIn));
        if (mayLogIn) {
            CodeMailSender.sendAfterCommit(context, mail, expiresAt);
        }
        showCode(context, state, null);
    }

    private boolean mayLogInWithCode(AuthenticationFlowContext context, EmailCodeSettings settings, String email) {
        UserModel user = findUser(context, email);
        if (user == null) {
            return settings.createAccounts();
        }
        return AccountPolicy.codeLoginRefusal(context.getSession(), context.getRealm(), user, email).isEmpty()
                && !AccountPolicy.usesPassword(
                        context.getSession(), context.getRealm(), user, email, settings.passwordRole());
    }

    private void submitCode(AuthenticationFlowContext context, EmailCodeSettings settings, LoginState state, String input) {
        String typed = input == null ? "" : input.replaceAll("[\\s-]", "");
        PendingCode code = state.code();
        if (code.isExpired()) {
            rejectCode(context, state, Errors.EXPIRED_CODE, "emailCodeExpired");
            return;
        }
        if (!Codes.isWellFormed(typed)) {
            // Cannot be a code, so it does not cost a try.
            rejectCode(context, state, Errors.INVALID_CODE, "emailCodeInvalid");
            return;
        }

        String email = state.email();
        CodeLimiter limiter = limiter(context, settings, email);
        if (limiter.isUsed(code.id())) {
            throw codeSubmittedAgain(context, state);
        }
        Guess guess = limiter.claimGuess(code.id(), code.digits());
        if (guess.status() != GuessStatus.ALLOWED) {
            boolean dailyLimit = guess.status() == GuessStatus.DAILY_LIMIT;
            rejectCode(context, state, dailyLimit ? Errors.SLOW_DOWN : Errors.INVALID_CODE,
                    dailyLimit ? "emailCodeDailyLimit" : "emailCodeTooManyTries");
            return;
        }
        boolean matches = Codes.matches(code.hash(), code.id(), email, typed);
        if (!matches || !code.usable()) {
            rejectCode(context, state, Errors.INVALID_CODE, "emailCodeInvalid");
            return;
        }
        limiter.release(guess);
        if (!limiter.consume(code.id())) {
            throw codeSubmittedAgain(context, state);
        }
        logIn(context, settings, state, email);
    }

    private static WebApplicationException codeSubmittedAgain(AuthenticationFlowContext context, LoginState state) {
        context.getEvent().detail(Details.EMAIL, state.email()).error(Errors.EXPIRED_CODE);
        return codeAlreadyUsed(context, state);
    }

    /**
     * Answers a request whose code another request of this login has already used, typically a
     * double submit. That request may still be logging in, and both share one authentication
     * session, so a flow result set here could undo its success. Keycloak sends the response of
     * this exception without touching the flow.
     */
    private static WebApplicationException codeAlreadyUsed(AuthenticationFlowContext context, LoginState state) {
        return new WebApplicationException(EmailCodeScreens.codeUsed(context, state.email()));
    }

    /** Keeps the state on success, so a double submit finds a used code rather than no login at all. */
    private void logIn(AuthenticationFlowContext context, EmailCodeSettings settings, LoginState state, String email) {
        ResolvedAccount account;
        UserModel user;
        try {
            String expectedUserId = context.getUser() == null ? null : context.getUser().getId();
            account = new AccountResolver(context, settings).resolve(email, expectedUserId);
            // The change is already committed, so record it even if the rest of the login fails.
            recordAccountChange(context, account, email);
            user = loadUser(context, account);
        } catch (LoginRefusedException e) {
            LOG.debugf("Email code login refused in realm %s: %s", context.getRealm().getName(), e.getMessage());
            refuse(context, state, email, e.eventError());
            return;
        } catch (RuntimeException e) {
            LOG.errorf(e, "Email code login failed in realm %s", context.getRealm().getName());
            refuse(context, state, email, Errors.GENERIC_AUTHENTICATION_ERROR);
            return;
        }

        context.setUser(user);
        context.success(EmailCodeAuthenticatorFactory.REFERENCE_CATEGORY);
    }

    private static UserModel loadUser(AuthenticationFlowContext context, ResolvedAccount account) {
        // On re-authentication this request loaded the user before the resolver changed it.
        boolean mayBeOutdated = context.getUser() != null || account.outcome() == Outcome.CLAIMED;
        UserModel user = mayBeOutdated
                ? UserRows.reload(context.getSession(), context.getRealm(), account.userId())
                : context.getSession().users().getUserById(context.getRealm(), account.userId());
        if (user == null) {
            throw new LoginRefusedException(Errors.USER_NOT_FOUND, "The account disappeared during login");
        }
        return user;
    }

    private static void recordAccountChange(AuthenticationFlowContext context, ResolvedAccount account, String email) {
        if (account.outcome() == Outcome.EXISTING) {
            return;
        }
        EventBuilder event = context.getEvent().clone().user(account.userId()).detail(Details.EMAIL, email);
        if (account.outcome() == Outcome.CREATED) {
            event.event(EventType.REGISTER)
                    .detail(Details.USERNAME, email)
                    .detail(Details.REGISTER_METHOD, REGISTER_METHOD);
        } else {
            event.event(EventType.VERIFY_EMAIL);
        }
        event.success();
    }

    private void refuse(AuthenticationFlowContext context, LoginState state, String email, String eventError) {
        context.getEvent().detail(Details.EMAIL, email).error(eventError);
        startOver(context, state, new FormMessage("emailCodeRefused"));
    }

    private void rejectCode(AuthenticationFlowContext context, LoginState state, String eventError, String message) {
        context.getEvent().detail(Details.EMAIL, state.email()).error(eventError);
        context.failureChallenge(
                Errors.EXPIRED_CODE.equals(eventError)
                        ? AuthenticationFlowError.EXPIRED_CODE : AuthenticationFlowError.INVALID_CREDENTIALS,
                EmailCodeScreens.code(context, state.email(), new FormMessage(EmailCodeScreens.CODE_FIELD, message)));
    }

    /** Keeps the visitor on the code screen when an earlier code for the same email may still work. */
    private void showSendProblem(AuthenticationFlowContext context, LoginState state, String email, FormMessage problem) {
        if (state.stage() == Stage.CODE && email.equals(state.email())) {
            showCode(context, state, problem);
        } else {
            state.clear();
            showEmail(context, email, problem);
        }
    }

    private void startOver(AuthenticationFlowContext context, LoginState state, FormMessage error) {
        startOver(context, state);
        showEmail(context, null, error);
    }

    private void startOver(AuthenticationFlowContext context, LoginState state) {
        if (state.stage() == Stage.PASSWORD) {
            PasswordRoute.leave(context);
        }
        state.clear();
    }

    private static void showEmail(AuthenticationFlowContext context, String prefill, FormMessage error) {
        context.challenge(EmailCodeScreens.email(context, prefill, error));
    }

    private static void showCode(AuthenticationFlowContext context, LoginState state, FormMessage error) {
        context.challenge(EmailCodeScreens.code(context, state.email(), error));
    }

    /**
     * With duplicate emails an address does not identify one account, and without the configured
     * password role nobody can tell who must not get a code. There is no safe way to run then.
     */
    private static boolean refuseUnsafeRealm(AuthenticationFlowContext context, EmailCodeSettings settings) {
        RealmModel realm = context.getRealm();
        if (realm.isDuplicateEmailsAllowed()) {
            LOG.errorf("Email code login cannot run in realm %s because it allows duplicate emails", realm.getName());
        } else if (!settings.passwordRole().isEmpty()
                && AccountPolicy.findRole(context.getSession(), realm, settings.passwordRole()).isEmpty()) {
            LOG.errorf("Email code login cannot run in realm %s because its password login role '%s' does not exist",
                    realm.getName(), settings.passwordRole());
        } else {
            return false;
        }
        context.getEvent().error(Errors.INVALID_CONFIG);
        context.failure(AuthenticationFlowError.INTERNAL_ERROR, EmailCodeScreens.misconfigured(context));
        return true;
    }

    private static UserModel findUser(AuthenticationFlowContext context, String email) {
        try {
            return context.getSession().users().getUserByEmail(context.getRealm(), email);
        } catch (ModelDuplicateException e) {
            LOG.warnf("More than one account uses the same email in realm %s", context.getRealm().getName());
            return null;
        }
    }

    private static LoginState state(AuthenticationFlowContext context) {
        return new LoginState(context.getAuthenticationSession(), context.getExecution().getId());
    }

    private static CodeLimiter limiter(AuthenticationFlowContext context, EmailCodeSettings settings, String email) {
        return new CodeLimiter(context.getSession().singleUseObjects(), context.getRealm(), email, settings);
    }

    @Override
    public boolean requiresUser() {
        return false;
    }

    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        return true;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
        // no per-user setup
    }

    @Override
    public void close() {
        // stateless
    }
}
