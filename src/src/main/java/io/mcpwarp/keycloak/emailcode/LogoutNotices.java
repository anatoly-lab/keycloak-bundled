package io.mcpwarp.keycloak.emailcode;

import org.apache.http.client.config.RequestConfig;
import org.jboss.logging.Logger;
import org.keycloak.OAuth2Constants;
import org.keycloak.common.util.Time;
import org.keycloak.http.simple.SimpleHttp;
import org.keycloak.models.AuthenticatedClientSessionModel;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.UserSessionModel;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.services.managers.ResourceAdminManager;

import java.io.IOException;
import java.util.List;
import java.util.Objects;

/**
 * OpenID Connect back-channel logout for sessions removed by {@link UnverifiedAccountCleaner}.
 *
 * <p>Keycloak's own back-channel logout calls the clients while it removes the session. A slow
 * client would then hold the cleanup transaction, and with it the lock on the account, open. So
 * the logout tokens are created while the session still exists and sent after the commit.
 */
final class LogoutNotices {

    /** One request to one client. Its {@code toString} hides the token. */
    record LogoutNotice(String clientId, String url, String token) {

        @Override
        public String toString() {
            return "LogoutNotice[clientId=" + clientId + "]";
        }
    }

    private static final int MAX_PENDING = 50;
    private static final int GIVE_UP_AFTER_SECONDS = 60;
    private static final RequestConfig TIMEOUTS = RequestConfig.custom()
            .setConnectTimeout(3_000).setConnectionRequestTimeout(3_000).setSocketTimeout(5_000).build();

    private static final Logger LOG = Logger.getLogger(LogoutNotices.class);
    private static final BackgroundWork NOTICES = new BackgroundWork("email-code-logout", MAX_PENDING);

    private LogoutNotices() {
    }

    /** One notice for each client of the session that has a back-channel logout URL. */
    static List<LogoutNotice> prepare(KeycloakSession session, UserSessionModel userSession) {
        return userSession.getAuthenticatedClientSessions().values().stream()
                .map(clientSession -> prepare(session, userSession, clientSession))
                .filter(Objects::nonNull)
                .toList();
    }

    private static LogoutNotice prepare(KeycloakSession session, UserSessionModel userSession,
                                        AuthenticatedClientSessionModel clientSession) {
        ClientModel client = clientSession.getClient();
        if (client == null || !client.isEnabled() || client.isFrontchannelLogout()
                || !OIDCLoginProtocol.LOGIN_PROTOCOL.equals(clientSession.getProtocol())) {
            return null;
        }
        String url = ResourceAdminManager.getBackchannelLogoutUrl(session, client);
        if (url == null || url.contains(ResourceAdminManager.CLIENT_SESSION_HOST_PROPERTY)) {
            return null;
        }
        ClientModel currentClient = session.getContext().getClient();
        try {
            // The token is signed the way the context's client asks for.
            session.getContext().setClient(client);
            String token = session.tokens().encode(
                    session.tokens().initLogoutToken(client, userSession.getUser(), clientSession));
            return new LogoutNotice(client.getClientId(), url, token);
        } catch (RuntimeException e) {
            LOG.warnf(e, "Could not create a logout token for client %s", client.getClientId());
            return null;
        } finally {
            session.getContext().setClient(currentClient);
        }
    }

    static void sendInBackground(KeycloakSession session, List<LogoutNotice> notices) {
        if (notices.isEmpty()) {
            return;
        }
        KeycloakSessionFactory factory = session.getKeycloakSessionFactory();
        if (!NOTICES.offer(NOTICES.executor(session), () -> send(factory, notices))) {
            LOG.warnf("Too many logout notices are waiting, %d clients are not told about removed sessions", notices.size());
        }
    }

    private static void send(KeycloakSessionFactory factory, List<LogoutNotice> notices) {
        int giveUpAt = Time.currentTime() + GIVE_UP_AFTER_SECONDS;
        KeycloakModelUtils.runJobInTransaction(factory, session -> {
            SimpleHttp http = SimpleHttp.create(session).withRequestConfig(TIMEOUTS);
            for (LogoutNotice notice : notices) {
                if (Time.currentTime() >= giveUpAt) {
                    LOG.warn("Clients are too slow, not sending the remaining logout notices");
                    return;
                }
                send(http, notice);
            }
        });
    }

    private static void send(SimpleHttp http, LogoutNotice notice) {
        try {
            int status = http.doPost(notice.url()).param(OAuth2Constants.LOGOUT_TOKEN, notice.token()).asStatus();
            LOG.debugf("Client %s answered a logout notice with status %d", notice.clientId(), status);
        } catch (IOException | RuntimeException e) {
            LOG.warnf(e, "Could not tell client %s about a removed session", notice.clientId());
        }
    }
}
