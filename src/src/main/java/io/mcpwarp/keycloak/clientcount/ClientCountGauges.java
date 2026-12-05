package io.mcpwarp.keycloak.clientcount;

import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.MultiGauge;
import io.micrometer.core.instrument.Tags;

import java.time.Clock;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Owns the client-count meters and the last published snapshot.
 *
 * <p>Each realm series is a {@link MultiGauge} row bound (strongly) to a per-realm
 * {@link AtomicLong} that lives for as long as the realm stays in successive snapshots, so a
 * scrape only ever reads the latest successfully counted value, never a superseded snapshot
 * object and never NaN. A realm that drops out of a snapshot has its row removed; a failed
 * refresh ({@link #clear()}) removes every row, so the alerting side sees the series go
 * missing rather than a stale number.
 *
 * <p>The timestamp gauge is registered on the first successful publish and only advances on
 * success, so it doubles as a "refresh stalled" signal.
 */
final class ClientCountGauges {

    static final String CLIENTS_METER = "keycloak.bundled.realm.clients";
    static final String LAST_REFRESH_METER = "keycloak.bundled.realm.clients.last.refresh.timestamp";
    static final String REALM_TAG = "realm";

    private final MeterRegistry registry;
    private final Clock clock;
    private final Map<String, AtomicLong> values = new HashMap<>();

    private MultiGauge clients;
    private volatile double lastRefreshEpochSeconds;
    private Gauge lastRefreshGauge;
    private volatile boolean closed;

    ClientCountGauges(MeterRegistry registry, Clock clock) {
        this.registry = registry;
        this.clock = clock;
        this.clients = newClientsGauge();
    }

    private MultiGauge newClientsGauge() {
        return MultiGauge.builder(CLIENTS_METER)
                .description("Number of clients in the realm (the count the Max Clients client registration "
                        + "policy compares against). Refreshed periodically on every node.")
                .register(registry);
    }

    boolean isClosed() {
        return closed;
    }

    /**
     * Replaces the published snapshot with {@code countsByRealmName} and stamps the refresh time.
     */
    synchronized void publish(Map<String, Long> countsByRealmName) {
        if (closed) {
            return;
        }
        List<MultiGauge.Row<?>> rows = new ArrayList<>(countsByRealmName.size());
        Map<String, AtomicLong> next = new HashMap<>(countsByRealmName.size());
        countsByRealmName.forEach((realmName, count) -> {
            AtomicLong holder = values.computeIfAbsent(realmName, k -> new AtomicLong());
            holder.set(count);
            next.put(realmName, holder);
            rows.add(MultiGauge.Row.of(Tags.of(REALM_TAG, realmName), holder, AtomicLong::doubleValue));
        });
        clients.register(rows, false);
        values.keySet().retainAll(next.keySet());

        lastRefreshEpochSeconds = clock.millis() / 1000.0;
        if (lastRefreshGauge == null) {
            lastRefreshGauge = Gauge.builder(LAST_REFRESH_METER, this, g -> g.lastRefreshEpochSeconds)
                    .description("Wall-clock epoch seconds of the last successful client-count refresh on this node.")
                    .baseUnit("seconds")
                    .strongReference(true)
                    .register(registry);
        }
    }

    /**
     * Removes every realm series after a failed refresh. The timestamp is left unchanged.
     *
     * <p>Also removes any {@value #CLIENTS_METER} meter still in the registry by name and starts
     * a fresh {@link MultiGauge}, so a {@code register} call that failed part-way can neither
     * leave a frozen series behind nor leave the MultiGauge believing a removed row still exists.
     */
    synchronized void clear() {
        try {
            clients.register(List.of(), false);
        } finally {
            values.clear();
            registry.find(CLIENTS_METER).meters().forEach(registry::remove);
            clients = newClientsGauge();
        }
    }

    synchronized void close() {
        closed = true;
        clear();
        if (lastRefreshGauge != null) {
            registry.remove(lastRefreshGauge);
            lastRefreshGauge = null;
        }
    }
}
