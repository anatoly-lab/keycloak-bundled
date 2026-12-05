package io.mcpwarp.keycloak.clientcount;

import org.keycloak.provider.ProviderFactory;

/**
 * Factory type for {@link ClientCountMetricsSpi}.
 */
public interface ClientCountMetricsProviderFactory extends ProviderFactory<ClientCountMetricsProvider> {
}
