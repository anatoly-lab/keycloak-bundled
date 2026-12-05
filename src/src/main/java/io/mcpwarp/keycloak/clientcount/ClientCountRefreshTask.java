package io.mcpwarp.keycloak.clientcount;

import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.timer.ScheduledTask;

import java.util.HashMap;
import java.util.Map;

/**
 * Counts clients per realm and publishes the result as one all-or-nothing snapshot.
 *
 * <p>Runs inside {@code ScheduledTaskRunner}'s transaction with no user on the session, so
 * {@code ClientProvider#getClientsCount} applies no fine-grained admin permission filter and
 * returns the same count {@code MaxClientsClientRegistrationPolicy} checks. On any failure
 * every realm series is removed and the exception is rethrown for the runner to log.
 */
final class ClientCountRefreshTask implements ScheduledTask {

    static final String TASK_NAME = "ClientCountMetricsRefreshTask";

    private final ClientCountGauges gauges;

    ClientCountRefreshTask(ClientCountGauges gauges) {
        this.gauges = gauges;
    }

    @Override
    public void run(KeycloakSession session) {
        // close() racing a tick that already passed the factory's pre-runner check.
        if (gauges.isClosed()) {
            return;
        }
        try {
            Map<String, Long> counts = new HashMap<>();
            session.realms().getRealmsStream()
                    .forEach(realm -> counts.put(realm.getName(), count(session, realm)));
            gauges.publish(counts);
        } catch (RuntimeException | Error e) {
            try {
                gauges.clear();
            } catch (RuntimeException | Error clearFailure) {
                e.addSuppressed(clearFailure);
            }
            throw e;
        }
    }

    private static long count(KeycloakSession session, RealmModel realm) {
        return session.clients().getClientsCount(realm);
    }

    @Override
    public String getTaskName() {
        return TASK_NAME;
    }
}
