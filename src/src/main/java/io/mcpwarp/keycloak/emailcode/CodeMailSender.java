package io.mcpwarp.keycloak.emailcode;

import io.mcpwarp.keycloak.emailcode.CodeMailRenderer.CodeMail;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.common.util.Time;
import org.keycloak.email.EmailException;
import org.keycloak.email.EmailSenderProvider;
import org.keycloak.events.Details;
import org.keycloak.events.Errors;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventType;
import org.keycloak.models.AbstractKeycloakTransaction;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.models.utils.KeycloakModelUtils;

import java.util.concurrent.ExecutorService;

/**
 * Delivers a code mail in the background once the login request has committed.
 *
 * <p>Waiting for SMTP in the request would make known emails measurably slower than unknown
 * ones, and showing a delivery error would reveal them outright. A failed delivery therefore
 * only shows up as an {@code email_send_failed} login error event. It still counts towards the
 * limits: giving the slot back would let known emails request more codes than unknown ones.
 *
 * <p>With a slow mail server the backlog is limited: beyond {@value #MAX_PENDING} mails new ones
 * fail at once, and a mail whose code has expired while waiting is not sent.
 */
final class CodeMailSender {

    static final int MAX_PENDING = 100;

    private static final Logger LOG = Logger.getLogger(CodeMailSender.class);
    private static final BackgroundWork MAILS = new BackgroundWork("email-code-mail", MAX_PENDING);

    private final KeycloakSessionFactory sessionFactory;
    private final String realmId;
    private final String clientId;
    private final String ipAddress;
    private final CodeMail mail;
    private final long expiresAt;

    private CodeMailSender(AuthenticationFlowContext context, CodeMail mail, long expiresAt) {
        this.sessionFactory = context.getSession().getKeycloakSessionFactory();
        this.realmId = context.getRealm().getId();
        this.clientId = context.getAuthenticationSession().getClient().getClientId();
        this.ipAddress = context.getEvent().getEvent().getIpAddress();
        this.mail = mail;
        this.expiresAt = expiresAt;
    }

    /** Whether the realm has the minimum SMTP settings Keycloak needs to send anything. */
    static boolean isConfigured(RealmModel realm) {
        var smtp = realm.getSmtpConfig();
        return smtp != null && isSet(smtp.get("host")) && isSet(smtp.get("from"));
    }

    static void sendAfterCommit(AuthenticationFlowContext context, CodeMail mail, long expiresAt) {
        CodeMailSender sender = new CodeMailSender(context, mail, expiresAt);
        ExecutorService executor = MAILS.executor(context.getSession());
        context.getSession().getTransactionManager().enlistAfterCompletion(new AbstractKeycloakTransaction() {
            @Override
            protected void commitImpl() {
                if (!MAILS.offer(executor, sender::deliver)) {
                    sender.recordFailure("too many mails are waiting", null);
                }
            }

            @Override
            protected void rollbackImpl() {
                // the visitor never got as far as the code screen
            }
        });
    }

    private void deliver() {
        if (Time.currentTime() >= expiresAt) {
            recordFailure("its code expired while it was waiting", null);
            return;
        }
        try {
            inRealm((session, realm) -> session.getProvider(EmailSenderProvider.class)
                    .send(realm.getSmtpConfig(), mail.address(), mail.subject(), mail.text(), mail.html()));
        } catch (RuntimeException e) {
            recordFailure("sending it failed", e);
        }
    }

    private void recordFailure(String reason, RuntimeException cause) {
        LOG.warnf(cause, "Email code not delivered in realm %s: %s", realmId, reason);
        try {
            inRealm((session, realm) -> new EventBuilder(realm, session)
                    .event(EventType.LOGIN)
                    .client(clientId)
                    .ipAddress(ipAddress)
                    .detail(Details.EMAIL, mail.address())
                    .detail(Details.REASON, reason)
                    .error(Errors.EMAIL_SEND_FAILED));
        } catch (RuntimeException e) {
            LOG.warnf(e, "Could not record a failed email code delivery in realm %s", realmId);
        }
    }

    private void inRealm(RealmTask task) {
        KeycloakModelUtils.runJobInTransaction(sessionFactory, session -> {
            RealmModel realm = session.realms().getRealm(realmId);
            if (realm == null) {
                return;
            }
            session.getContext().setRealm(realm);
            try {
                task.run(session, realm);
            } catch (EmailException e) {
                throw new IllegalStateException("Email delivery failed", e);
            }
        });
    }

    private static boolean isSet(String value) {
        return value != null && !value.isBlank();
    }

    @FunctionalInterface
    private interface RealmTask {
        void run(KeycloakSession session, RealmModel realm) throws EmailException;
    }
}
