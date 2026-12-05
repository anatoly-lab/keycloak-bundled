package io.mcpwarp.keycloak.clientcount;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.keycloak.models.ClientProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RealmProvider;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Clock;
import java.util.Map;
import java.util.stream.Stream;

import static io.mcpwarp.keycloak.clientcount.ClientCountGauges.CLIENTS_METER;
import static io.mcpwarp.keycloak.clientcount.ClientCountGauges.LAST_REFRESH_METER;
import static io.mcpwarp.keycloak.clientcount.ClientCountGauges.REALM_TAG;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link ClientCountRefreshTask}: counts every realm through the public
 * {@code ClientProvider} API, publishes all-or-nothing, and does nothing once closed.
 */
@ExtendWith(MockitoExtension.class)
class ClientCountRefreshTaskTest {

    @Mock
    private KeycloakSession session;
    @Mock
    private RealmProvider realms;
    @Mock
    private ClientProvider clients;
    @Mock
    private RealmModel master;
    @Mock
    private RealmModel ankimcp;

    private SimpleMeterRegistry registry;
    private ClientCountGauges gauges;
    private ClientCountRefreshTask task;

    @BeforeEach
    void setUp() {
        registry = new SimpleMeterRegistry();
        gauges = new ClientCountGauges(registry, Clock.systemUTC());
        task = new ClientCountRefreshTask(gauges);
    }

    private void twoRealms() {
        when(session.realms()).thenReturn(realms);
        when(session.clients()).thenReturn(clients);
        when(master.getName()).thenReturn("master");
        when(ankimcp.getName()).thenReturn("ankimcp");
        when(realms.getRealmsStream()).thenAnswer(inv -> Stream.of(master, ankimcp));
    }

    @Test
    void run_publishesCountPerRealmName() {
        twoRealms();
        when(clients.getClientsCount(master)).thenReturn(7L);
        when(clients.getClientsCount(ankimcp)).thenReturn(80001L);

        task.run(session);

        assertThat(registry.find(CLIENTS_METER).tag(REALM_TAG, "master").gauge().value()).isEqualTo(7.0);
        assertThat(registry.find(CLIENTS_METER).tag(REALM_TAG, "ankimcp").gauge().value()).isEqualTo(80001.0);
        assertThat(registry.find(LAST_REFRESH_METER).gauge()).isNotNull();
    }

    @Test
    void run_failureOnAnyRealm_removesAllSeriesAndRethrows() {
        gauges.publish(Map.of("master", 7L, "ankimcp", 10L));
        double timestampBefore = registry.find(LAST_REFRESH_METER).gauge().value();
        twoRealms();
        when(clients.getClientsCount(master)).thenReturn(7L);
        RuntimeException failure = new IllegalStateException("db down");
        when(clients.getClientsCount(ankimcp)).thenThrow(failure);

        assertThatThrownBy(() -> task.run(session)).isSameAs(failure);

        assertThat(registry.find(CLIENTS_METER).gauges()).isEmpty();
        assertThat(registry.find(LAST_REFRESH_METER).gauge().value()).isEqualTo(timestampBefore);
    }

    @Test
    void run_clearFailure_isSuppressedOntoOriginalException() {
        ClientCountGauges failingGauges = mock(ClientCountGauges.class);
        RuntimeException clearFailure = new IllegalStateException("registry broken");
        doThrow(clearFailure).when(failingGauges).clear();
        RuntimeException failure = new IllegalStateException("db down");
        when(session.realms()).thenThrow(failure);

        assertThatThrownBy(() -> new ClientCountRefreshTask(failingGauges).run(session))
                .isSameAs(failure)
                .satisfies(e -> assertThat(e.getSuppressed()).containsExactly(clearFailure));
    }

    @Test
    void run_afterClose_touchesNoProvider() {
        gauges.close();

        task.run(session);

        verifyNoInteractions(session);
    }
}
