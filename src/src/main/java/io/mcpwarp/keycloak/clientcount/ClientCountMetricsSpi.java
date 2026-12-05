package io.mcpwarp.keycloak.clientcount;

import org.keycloak.provider.Provider;
import org.keycloak.provider.ProviderFactory;
import org.keycloak.provider.Spi;

/**
 * Custom SPI hosting the per-realm client-count gauges. It exists only so that
 * {@link DefaultClientCountMetricsProviderFactory#postInit} runs on every node at startup:
 * Keycloak initialises every factory of every loaded SPI whether or not anything requests a
 * provider, and unlike an event listener or authenticator nothing here is selectable in the
 * admin console. Temporary: delete this package once CIMD replaces anonymous DCR.
 */
public class ClientCountMetricsSpi implements Spi {

    public static final String NAME = "client-count-metrics";

    @Override
    public boolean isInternal() {
        return false;
    }

    @Override
    public String getName() {
        return NAME;
    }

    @Override
    public Class<? extends Provider> getProviderClass() {
        return ClientCountMetricsProvider.class;
    }

    @Override
    @SuppressWarnings("rawtypes")
    public Class<? extends ProviderFactory> getProviderFactoryClass() {
        return ClientCountMetricsProviderFactory.class;
    }
}
