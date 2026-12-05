package io.mcpwarp.keycloak.clientcount;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.keycloak.Config;
import org.keycloak.common.util.Environment;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.utils.PostMigrationEvent;
import org.keycloak.timer.TimerProvider;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static io.mcpwarp.keycloak.clientcount.DefaultClientCountMetricsProviderFactory.DEFAULT_INITIAL_DELAY_SECONDS;
import static io.mcpwarp.keycloak.clientcount.DefaultClientCountMetricsProviderFactory.DEFAULT_REFRESH_INTERVAL_SECONDS;
import static io.mcpwarp.keycloak.clientcount.DefaultClientCountMetricsProviderFactory.INITIAL_DELAY;
import static io.mcpwarp.keycloak.clientcount.DefaultClientCountMetricsProviderFactory.REFRESH_INTERVAL;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link DefaultClientCountMetricsProviderFactory}: config defaults and
 * validation, scheduling on {@link PostMigrationEvent} (after bootstrap) on this node's
 * {@link TimerProvider}, nothing in non-server mode, and no task work after close.
 */
@ExtendWith(MockitoExtension.class)
class DefaultClientCountMetricsProviderFactoryTest {

    @Mock
    private Config.Scope config;
    @Mock
    private KeycloakSessionFactory sessionFactory;
    @Mock
    private KeycloakSession session;
    @Mock
    private TimerProvider timer;

    private final DefaultClientCountMetricsProviderFactory factory = new DefaultClientCountMetricsProviderFactory();

    @AfterEach
    void tearDown() {
        factory.close();
        System.clearProperty(Environment.PROFILE);
    }

    private void configure(int refreshInterval, int initialDelay) {
        when(config.getInt(REFRESH_INTERVAL, DEFAULT_REFRESH_INTERVAL_SECONDS)).thenReturn(refreshInterval);
        when(config.getInt(INITIAL_DELAY, DEFAULT_INITIAL_DELAY_SECONDS)).thenReturn(initialDelay);
    }

    private void expectTimer() {
        when(sessionFactory.create()).thenReturn(session);
        when(session.getProvider(TimerProvider.class)).thenReturn(timer);
    }

    @Test
    void postInit_registersForPostMigrationEventWithoutScheduling() {
        configure(DEFAULT_REFRESH_INTERVAL_SECONDS, DEFAULT_INITIAL_DELAY_SECONDS);
        factory.init(config);

        factory.postInit(sessionFactory);

        verify(sessionFactory).register(factory);
        verify(sessionFactory, never()).create();
    }

    @Test
    void postMigrationEvent_schedulesWithDefaults() {
        configure(DEFAULT_REFRESH_INTERVAL_SECONDS, DEFAULT_INITIAL_DELAY_SECONDS);
        expectTimer();
        factory.init(config);
        factory.postInit(sessionFactory);

        factory.onEvent(new PostMigrationEvent(sessionFactory));

        verify(timer).schedule(any(Runnable.class), eq(10_000L), eq(60_000L),
                eq(ClientCountRefreshTask.TASK_NAME));
        verify(session).close();
    }

    @Test
    void postMigrationEvent_schedulesWithConfiguredValues() {
        configure(1, 0);
        expectTimer();
        factory.init(config);
        factory.postInit(sessionFactory);

        factory.onEvent(new PostMigrationEvent(sessionFactory));

        verify(timer).schedule(any(Runnable.class), eq(0L), eq(1_000L),
                eq(ClientCountRefreshTask.TASK_NAME));
    }

    @Test
    void repeatedPostMigrationEvent_schedulesOnce() {
        configure(DEFAULT_REFRESH_INTERVAL_SECONDS, DEFAULT_INITIAL_DELAY_SECONDS);
        expectTimer();
        factory.init(config);
        factory.postInit(sessionFactory);

        factory.onEvent(new PostMigrationEvent(sessionFactory));
        factory.onEvent(new PostMigrationEvent(sessionFactory));

        verify(timer, times(1)).schedule(any(Runnable.class), anyLong(), anyLong(), anyString());
    }

    @Test
    void nonServerMode_postInitDoesNothing() {
        System.setProperty(Environment.PROFILE, Environment.NON_SERVER_MODE);
        configure(DEFAULT_REFRESH_INTERVAL_SECONDS, DEFAULT_INITIAL_DELAY_SECONDS);
        factory.init(config);

        factory.postInit(sessionFactory);

        verifyNoInteractions(sessionFactory);
    }

    @Test
    void close_unregistersListener() {
        configure(DEFAULT_REFRESH_INTERVAL_SECONDS, DEFAULT_INITIAL_DELAY_SECONDS);
        factory.init(config);
        factory.postInit(sessionFactory);

        factory.close();

        verify(sessionFactory).unregister(factory);
    }

    @Test
    void tickAfterClose_opensNoSession() {
        configure(DEFAULT_REFRESH_INTERVAL_SECONDS, DEFAULT_INITIAL_DELAY_SECONDS);
        expectTimer();
        factory.init(config);
        factory.postInit(sessionFactory);
        factory.onEvent(new PostMigrationEvent(sessionFactory));
        ArgumentCaptor<Runnable> scheduled = ArgumentCaptor.forClass(Runnable.class);
        verify(timer).schedule(scheduled.capture(), anyLong(), anyLong(), anyString());

        factory.close();
        scheduled.getValue().run();

        verify(sessionFactory, times(1)).create();
    }

    @ParameterizedTest
    @ValueSource(ints = {0, -1})
    void init_rejectsNonPositiveRefreshInterval(int refreshInterval) {
        configure(refreshInterval, DEFAULT_INITIAL_DELAY_SECONDS);

        assertThatThrownBy(() -> factory.init(config))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("refresh-interval");
    }

    @Test
    void init_rejectsNegativeInitialDelay() {
        configure(DEFAULT_REFRESH_INTERVAL_SECONDS, -1);

        assertThatThrownBy(() -> factory.init(config))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("initial-delay");
    }

    @Test
    void dependsOnTimerSoItIsInitialisedFirstAndClosedLast() {
        assertThat(factory.dependsOn()).containsExactly(TimerProvider.class);
    }

    @Test
    void closeBeforePostInit_isSafe() {
        factory.close();
    }

    @Test
    void providerIdAndSpiName() {
        assertThat(factory.getId()).isEqualTo("default");
        assertThat(new ClientCountMetricsSpi().getName()).isEqualTo("client-count-metrics");
        assertThat(new ClientCountMetricsSpi().getProviderFactoryClass())
                .isEqualTo(ClientCountMetricsProviderFactory.class);
    }
}
