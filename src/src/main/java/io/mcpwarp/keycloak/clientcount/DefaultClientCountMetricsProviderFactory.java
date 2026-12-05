package io.mcpwarp.keycloak.clientcount;

import io.micrometer.core.instrument.Metrics;
import org.jboss.logging.Logger;
import org.keycloak.Config;
import org.keycloak.common.util.Environment;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.utils.PostMigrationEvent;
import org.keycloak.provider.Provider;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;
import org.keycloak.provider.ProviderEvent;
import org.keycloak.provider.ProviderEventListener;
import org.keycloak.services.scheduled.ScheduledTaskRunner;
import org.keycloak.timer.TimerProvider;

import java.time.Clock;
import java.util.List;
import java.util.Set;

/**
 * Schedules {@link ClientCountRefreshTask} on this node's {@link TimerProvider} and exports
 * the results on Micrometer's global registry (scraped at the management {@code /metrics}
 * endpoint):
 * <ul>
 *     <li>{@code keycloak_bundled_realm_clients{realm="<realm name>"}}</li>
 *     <li>{@code keycloak_bundled_realm_clients_last_refresh_timestamp_seconds}</li>
 * </ul>
 *
 * <p>Deliberately per-node (plain {@code ScheduledTaskRunner}, not cluster-aware): every pod
 * must export a fresh value. Runtime options, in seconds:
 * {@code --spi-client-count-metrics--default--refresh-interval} (default 60, must be &gt; 0) and
 * {@code --spi-client-count-metrics--default--initial-delay} (default 10, must be &gt;= 0).
 *
 * <p>Scheduling waits for {@link PostMigrationEvent}, the same hook upstream's
 * {@code DefaultDatastoreProviderFactory} uses for its scheduled tasks. {@code postInit} runs
 * before {@code KeycloakApplication} bootstraps (creates the master realm, imports realms) in
 * its own transaction, so a refresh timed from {@code postInit} can count an empty or
 * incomplete realm list on a fresh database and leave it published for a whole interval.
 * Nothing is scheduled in non-server mode (export/import), where the timer ignores tasks.
 *
 * <p>Micrometer and the timer are never touched before that event: factories are
 * instantiated during {@code kc.sh build} augmentation without being initialised.
 */
public class DefaultClientCountMetricsProviderFactory
        implements ClientCountMetricsProviderFactory, ProviderEventListener {

    public static final String PROVIDER_ID = "default";

    static final String REFRESH_INTERVAL = "refreshInterval";
    static final String INITIAL_DELAY = "initialDelay";
    static final int DEFAULT_REFRESH_INTERVAL_SECONDS = 60;
    static final int DEFAULT_INITIAL_DELAY_SECONDS = 10;

    private static final Logger LOGGER = Logger.getLogger(DefaultClientCountMetricsProviderFactory.class);

    private static final ClientCountMetricsProvider NOOP_PROVIDER = () -> {
    };

    private int refreshIntervalSeconds = DEFAULT_REFRESH_INTERVAL_SECONDS;
    private int initialDelaySeconds = DEFAULT_INITIAL_DELAY_SECONDS;
    private ClientCountGauges gauges;
    private Runnable onClose;

    @Override
    public ClientCountMetricsProvider create(KeycloakSession session) {
        return NOOP_PROVIDER;
    }

    @Override
    public void init(Config.Scope config) {
        refreshIntervalSeconds = config.getInt(REFRESH_INTERVAL, DEFAULT_REFRESH_INTERVAL_SECONDS);
        initialDelaySeconds = config.getInt(INITIAL_DELAY, DEFAULT_INITIAL_DELAY_SECONDS);
        if (refreshIntervalSeconds <= 0) {
            throw new IllegalArgumentException("spi-" + ClientCountMetricsSpi.NAME + "--" + PROVIDER_ID
                    + "--refresh-interval must be > 0 seconds, got " + refreshIntervalSeconds);
        }
        if (initialDelaySeconds < 0) {
            throw new IllegalArgumentException("spi-" + ClientCountMetricsSpi.NAME + "--" + PROVIDER_ID
                    + "--initial-delay must be >= 0 seconds, got " + initialDelaySeconds);
        }
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        if (Environment.isNonServerMode()) {
            return;
        }
        factory.register(this);
        onClose = () -> factory.unregister(this);
    }

    @Override
    public void onEvent(ProviderEvent event) {
        if (event instanceof PostMigrationEvent postMigration) {
            schedule(postMigration.getFactory());
        }
    }

    private synchronized void schedule(KeycloakSessionFactory factory) {
        if (gauges != null) {
            return;
        }
        ClientCountGauges newGauges = new ClientCountGauges(Metrics.globalRegistry, Clock.systemUTC());
        gauges = newGauges;
        ScheduledTaskRunner runner = new ScheduledTaskRunner(factory, new ClientCountRefreshTask(newGauges));
        // Checked before the runner opens a session, so a tick between close() and the timer's own
        // shutdown neither touches the DB nor logs "Failed to run scheduled task".
        Runnable unlessClosed = () -> {
            if (!newGauges.isClosed()) {
                runner.run();
            }
        };
        try (KeycloakSession session = factory.create()) {
            session.getProvider(TimerProvider.class).schedule(
                    unlessClosed,
                    initialDelaySeconds * 1000L,
                    refreshIntervalSeconds * 1000L,
                    ClientCountRefreshTask.TASK_NAME);
        }
        LOGGER.infof("Client count metrics scheduled: initial delay %ds, interval %ds",
                initialDelaySeconds, refreshIntervalSeconds);
    }

    @Override
    public synchronized void close() {
        if (onClose != null) {
            onClose.run();
            onClose = null;
        }
        if (gauges != null) {
            gauges.close();
        }
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public Set<Class<? extends Provider>> dependsOn() {
        return Set.of(TimerProvider.class);
    }

    @Override
    public List<ProviderConfigProperty> getConfigMetadata() {
        return ProviderConfigurationBuilder.create()
                .property()
                .name(REFRESH_INTERVAL)
                .type(ProviderConfigProperty.INTEGER_TYPE)
                .defaultValue(DEFAULT_REFRESH_INTERVAL_SECONDS)
                .helpText("Seconds between client count refreshes on each node. Must be > 0.")
                .add()
                .property()
                .name(INITIAL_DELAY)
                .type(ProviderConfigProperty.INTEGER_TYPE)
                .defaultValue(DEFAULT_INITIAL_DELAY_SECONDS)
                .helpText("Seconds after server bootstrap before the first client count refresh. Must be >= 0.")
                .add()
                .build();
    }
}
