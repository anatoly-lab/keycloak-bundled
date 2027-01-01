package io.mcpwarp.keycloak.emailcode;

import io.mcpwarp.keycloak.emailcode.LogoutNotices.LogoutNotice;
import io.mcpwarp.keycloak.emailcode.UnverifiedAccountCleaner.CleanupRefusedException;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.events.Errors;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.KeycloakModelUtils;

import java.util.List;
import java.util.Optional;

/**
 * Turns a verified email into the account to log in, creating or cleaning it up when needed.
 *
 * <p>Everything is decided afresh here because the account may have changed since the code was
 * sent. The work runs in transactions of its own, so it is complete before the login continues.
 *
 * <p>An account with an unverified email is cleaned up twice, and its email is only marked
 * verified by the second pass. The first pass takes away everything a stranger could start a new
 * request with. The second catches what a request that was already running has added meanwhile;
 * the row lock does not stop those, as databases let other tables refer to a locked user. Only a
 * request that began before the first pass and commits after the second gets through. If the
 * second pass fails, the email stays unverified and the next code login does both again.
 */
final class AccountResolver {

    private static final Logger LOG = Logger.getLogger(AccountResolver.class);
    private static final String TASK_NAME = "email-code-login";

    enum Outcome { EXISTING, CLAIMED, CREATED }

    record ResolvedAccount(String userId, Outcome outcome) {
    }

    private enum Pass { FIRST, SECOND }

    private record Attempt(ResolvedAccount account, List<LogoutNotice> notices) {

        Attempt(UserModel user, Outcome outcome) {
            this(new ResolvedAccount(user.getId(), outcome), List.of());
        }
    }

    private final AuthenticationFlowContext context;
    private final EmailCodeSettings settings;

    AccountResolver(AuthenticationFlowContext context, EmailCodeSettings settings) {
        this.context = context;
        this.settings = settings;
    }

    /**
     * @param expectedUserId the user who is re-authenticating, or {@code null} on a normal login
     * @throws LoginRefusedException when the owner of the email may not log in with a code
     */
    ResolvedAccount resolve(String email, String expectedUserId) {
        ResolvedAccount account = run(email, expectedUserId, Pass.FIRST);
        if (account.outcome() != Outcome.CLAIMED) {
            return account;
        }
        try {
            return run(email, expectedUserId, Pass.SECOND);
        } catch (RuntimeException e) {
            // Any other refusal is an ordinary one, such as an account disabled since the first pass.
            if (!(e instanceof LoginRefusedException) || e instanceof CleanupRefusedException) {
                LOG.errorf(e, "Cleaning up the unverified account %s in realm %s did not finish and its login was refused. "
                                + "Its email is still unverified, so the next code login repeats the cleanup. Check the account "
                                + "for credentials, identity provider links and consents its owner does not know",
                        account.userId(), context.getRealm().getName());
            }
            throw e;
        }
    }

    private ResolvedAccount run(String email, String expectedUserId, Pass pass) {
        Attempt attempt;
        try {
            attempt = inNewTransaction(email, expectedUserId, pass);
        } catch (LoginRefusedException e) {
            throw e;
        } catch (RuntimeException e) {
            // Two first logins for one email race for the unique email; the loser finds the winner's account.
            LOG.debug("Retrying an email code login after a failed attempt", e);
            attempt = inNewTransaction(email, expectedUserId, pass);
        }
        LogoutNotices.sendInBackground(context.getSession(), attempt.notices());
        return attempt.account();
    }

    private Attempt attempt(KeycloakSession session, String email, String expectedUserId, Pass pass) {
        RealmModel realm = session.getContext().getRealm();
        UserModel user = session.users().getUserByEmail(realm, email);
        if (expectedUserId != null && (user == null || !expectedUserId.equals(user.getId()))) {
            throw new LoginRefusedException(Errors.DIFFERENT_USER_AUTHENTICATING, "The code belongs to another account");
        }
        if (user == null) {
            if (!settings.createAccounts()) {
                throw new LoginRefusedException(Errors.USER_NOT_FOUND, "No account and account creation is off");
            }
            return new Attempt(AccountCreator.create(session, email), Outcome.CREATED);
        }

        requireCodeLogin(session, realm, user, email);
        if (user.isEmailVerified()) {
            return new Attempt(user, Outcome.EXISTING);
        }

        // Another code login may be verifying the same account, so look again once it has finished.
        UserModel locked = UserRows.lockAndReload(session, realm, user.getId());
        if (locked == null) {
            throw new LoginRefusedException(Errors.USER_NOT_FOUND, "The account disappeared during login");
        }
        requireCodeLogin(session, realm, locked, email);
        if (locked.isEmailVerified()) {
            return new Attempt(locked, Outcome.EXISTING);
        }
        UnverifiedAccountCleaner cleaner = new UnverifiedAccountCleaner(
                session, realm, context.getAuthenticationSession().getParentSession().getId());
        List<LogoutNotice> notices = cleaner.removeAccess(locked);
        if (pass == Pass.SECOND) {
            cleaner.markVerified(locked);
        }
        return new Attempt(new ResolvedAccount(locked.getId(), Outcome.CLAIMED), notices);
    }

    private void requireCodeLogin(KeycloakSession session, RealmModel realm, UserModel user, String email) {
        Optional<String> refusal = AccountPolicy.codeLoginRefusal(session, realm, user, email);
        if (refusal.isPresent()) {
            throw new LoginRefusedException(refusal.get(), "The account may not log in");
        }
        if (AccountPolicy.usesPassword(session, realm, user, email, settings.passwordRole())) {
            throw new LoginRefusedException(Errors.NOT_ALLOWED, "The account must use its password");
        }
    }

    private Attempt inNewTransaction(String email, String expectedUserId, Pass pass) {
        KeycloakSessionFactory factory = context.getSession().getKeycloakSessionFactory();
        return KeycloakModelUtils.runJobInTransactionWithResult(factory, context.getSession().getContext(),
                session -> attempt(session, email, expectedUserId, pass), TASK_NAME);
    }
}
