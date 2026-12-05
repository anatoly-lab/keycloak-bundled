package io.mcpwarp.keycloak.clientcount;

import org.keycloak.provider.Provider;

/**
 * Marker provider type for {@link ClientCountMetricsSpi}. Carries no behaviour: all work
 * happens in the factory's scheduled task.
 */
public interface ClientCountMetricsProvider extends Provider {
}
