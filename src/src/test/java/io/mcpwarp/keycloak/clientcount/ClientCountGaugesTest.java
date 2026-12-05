package io.mcpwarp.keycloak.clientcount;

import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.composite.CompositeMeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import static io.mcpwarp.keycloak.clientcount.ClientCountGauges.CLIENTS_METER;
import static io.mcpwarp.keycloak.clientcount.ClientCountGauges.LAST_REFRESH_METER;
import static io.mcpwarp.keycloak.clientcount.ClientCountGauges.REALM_TAG;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * Unit tests for {@link ClientCountGauges}: per-realm series follow the latest snapshot,
 * failures and shutdown remove them, also through a composite registry like Keycloak's
 * {@code Metrics.globalRegistry}.
 */
class ClientCountGaugesTest {

    private static final Instant T0 = Instant.parse("2026-12-05T10:00:00Z");

    private SimpleMeterRegistry registry;
    private MutableClock clock;
    private ClientCountGauges gauges;

    @BeforeEach
    void setUp() {
        registry = new SimpleMeterRegistry();
        clock = new MutableClock(T0);
        gauges = new ClientCountGauges(registry, clock);
    }

    @Test
    void nothingRegisteredBeforeFirstPublish() {
        assertThat(registry.find(CLIENTS_METER).gauges()).isEmpty();
        assertThat(registry.find(LAST_REFRESH_METER).gauge()).isNull();
    }

    @Test
    void publish_registersOneSeriesPerRealmWithItsCount() {
        gauges.publish(Map.of("master", 7L, "ankimcp", 81234L));

        assertThat(realmNames()).containsExactlyInAnyOrder("master", "ankimcp");
        assertThat(value("master")).isEqualTo(7.0);
        assertThat(value("ankimcp")).isEqualTo(81234.0);
    }

    @Test
    void publish_registersTimestampInEpochSeconds() {
        gauges.publish(Map.of("master", 7L));

        Gauge timestamp = registry.find(LAST_REFRESH_METER).gauge();
        assertThat(timestamp).isNotNull();
        assertThat(timestamp.getId().getBaseUnit()).isEqualTo("seconds");
        assertThat(timestamp.value()).isEqualTo(T0.getEpochSecond());
    }

    @Test
    void republish_updatesValuesInPlaceAndAdvancesTimestamp() {
        gauges.publish(Map.of("ankimcp", 10L));
        Gauge before = registry.find(CLIENTS_METER).tag(REALM_TAG, "ankimcp").gauge();

        clock.instant = T0.plusSeconds(60);
        gauges.publish(Map.of("ankimcp", 13L));

        Gauge after = registry.find(CLIENTS_METER).tag(REALM_TAG, "ankimcp").gauge();
        assertThat(after).isSameAs(before);
        assertThat(after.value()).isEqualTo(13.0);
        assertThat(registry.find(LAST_REFRESH_METER).gauge().value()).isEqualTo(T0.getEpochSecond() + 60);
    }

    @Test
    void republish_dropsRealmsMissingFromSnapshot() {
        gauges.publish(Map.of("master", 7L, "deleted", 3L));

        gauges.publish(Map.of("master", 7L, "created", 6L));

        assertThat(realmNames()).containsExactlyInAnyOrder("master", "created");
        assertThat(value("created")).isEqualTo(6.0);
    }

    @Test
    void realmReappearingAfterRemoval_reportsItsNewCount() {
        gauges.publish(Map.of("flaky", 5L));
        gauges.publish(Map.of());
        gauges.publish(Map.of("flaky", 9L));

        assertThat(value("flaky")).isEqualTo(9.0);
    }

    @Test
    void clear_removesAllRealmSeriesAndKeepsTimestamp() {
        gauges.publish(Map.of("master", 7L, "ankimcp", 10L));
        clock.instant = T0.plusSeconds(60);

        gauges.clear();

        assertThat(registry.find(CLIENTS_METER).gauges()).isEmpty();
        assertThat(registry.find(LAST_REFRESH_METER).gauge().value()).isEqualTo(T0.getEpochSecond());
    }

    @Test
    void publishAfterClear_restoresSeries() {
        gauges.publish(Map.of("master", 7L));
        gauges.clear();

        gauges.publish(Map.of("master", 8L));

        assertThat(value("master")).isEqualTo(8.0);
    }

    @Test
    void close_removesEverythingAndIgnoresLaterPublish() {
        gauges.publish(Map.of("master", 7L));

        gauges.close();
        gauges.publish(Map.of("master", 8L));

        assertThat(registry.find(CLIENTS_METER).gauges()).isEmpty();
        assertThat(registry.find(LAST_REFRESH_METER).gauge()).isNull();
    }

    @Test
    void clear_removesStrayMetersLeftOutsideTheMultiGauge() {
        gauges.publish(Map.of("master", 7L));
        Gauge.builder(CLIENTS_METER, () -> 42).tag(REALM_TAG, "orphan").register(registry);

        gauges.clear();
        assertThat(registry.find(CLIENTS_METER).gauges()).isEmpty();

        gauges.publish(Map.of("master", 8L));
        assertThat(realmNames()).containsExactly("master");
        assertThat(value("master")).isEqualTo(8.0);
    }

    @Test
    void compositeRegistry_childFollowsPublishClearAndReAdd() {
        CompositeMeterRegistry composite = new CompositeMeterRegistry();
        SimpleMeterRegistry child = new SimpleMeterRegistry();
        composite.add(child);
        ClientCountGauges onComposite = new ClientCountGauges(composite, clock);

        onComposite.publish(Map.of("ankimcp", 10L));
        onComposite.publish(Map.of("ankimcp", 11L));
        assertThat(child.find(CLIENTS_METER).tag(REALM_TAG, "ankimcp").gauge().value()).isEqualTo(11.0);
        assertThat(child.find(LAST_REFRESH_METER).gauge()).isNotNull();

        onComposite.clear();
        assertThat(child.find(CLIENTS_METER).gauges()).isEmpty();

        onComposite.publish(Map.of("ankimcp", 12L));
        assertThat(child.find(CLIENTS_METER).tag(REALM_TAG, "ankimcp").gauge().value()).isEqualTo(12.0);
    }

    @Test
    void compositeRegistry_childAttachedAfterPublishSeesSeries() {
        CompositeMeterRegistry composite = new CompositeMeterRegistry();
        ClientCountGauges onComposite = new ClientCountGauges(composite, clock);
        onComposite.publish(Map.of("master", 7L));

        SimpleMeterRegistry child = new SimpleMeterRegistry();
        composite.add(child);

        assertThat(child.find(CLIENTS_METER).tag(REALM_TAG, "master").gauge().value()).isEqualTo(7.0);
    }

    private Set<String> realmNames() {
        return registry.find(CLIENTS_METER).gauges().stream()
                .map(g -> g.getId().getTag(REALM_TAG))
                .collect(Collectors.toSet());
    }

    private double value(String realmName) {
        Gauge gauge = registry.find(CLIENTS_METER).tag(REALM_TAG, realmName).gauge();
        assertThat(gauge).as("gauge for realm %s", realmName).isNotNull();
        return gauge.value();
    }

    private static final class MutableClock extends Clock {
        private Instant instant;

        private MutableClock(Instant instant) {
            this.instant = instant;
        }

        @Override
        public ZoneOffset getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return instant;
        }
    }
}
