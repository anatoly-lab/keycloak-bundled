package io.mcpwarp.keycloak.clientcount.it;

import io.restassured.RestAssured;
import io.restassured.http.ContentType;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.time.Duration;
import java.util.Map;
import java.util.OptionalDouble;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static io.restassured.RestAssured.given;
import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

/**
 * End-to-end check of the {@code client-count-metrics} SPI against the bundled image: the
 * management {@code /metrics} endpoint exports {@code keycloak_bundled_realm_clients} per realm,
 * follows client creation, and drops the series when the realm is deleted.
 *
 * <p>{@code start-dev} re-augments with default build options, so {@code KC_METRICS_ENABLED}
 * has to be passed here even though the image bakes {@code --metrics-enabled=true}. Refresh
 * interval and initial delay are cut to 1s so the test doesn't wait on the 60s/10s defaults.
 */
@Testcontainers
class ClientCountMetricsIT {

    private static final String IMAGE_REF =
            System.getProperty("image.ref", "ghcr.io/anatoly-lab/keycloak-bundled:latest");

    private static final String ADMIN_USER = "admin";
    private static final String ADMIN_PASSWORD = "admin";
    private static final String TEST_REALM = "clientcounttest";
    private static final String CLIENTS_METRIC = "keycloak_bundled_realm_clients";
    private static final String TIMESTAMP_METRIC = "keycloak_bundled_realm_clients_last_refresh_timestamp_seconds";
    private static final Duration REFRESH_TIMEOUT = Duration.ofSeconds(30);

    @Container
    @SuppressWarnings("resource")
    private static final GenericContainer<?> KEYCLOAK = new GenericContainer<>(IMAGE_REF)
            .withEnv("KC_BOOTSTRAP_ADMIN_USERNAME", ADMIN_USER)
            .withEnv("KC_BOOTSTRAP_ADMIN_PASSWORD", ADMIN_PASSWORD)
            .withEnv("KC_HEALTH_ENABLED", "true")
            .withEnv("KC_METRICS_ENABLED", "true")
            .withEnv("KC_SPI_CLIENT_COUNT_METRICS__DEFAULT__REFRESH_INTERVAL", "1")
            .withEnv("KC_SPI_CLIENT_COUNT_METRICS__DEFAULT__INITIAL_DELAY", "1")
            .withCommand("start-dev")
            .withLogConsumer(frame -> System.out.print("[KC] " + frame.getUtf8String()))
            .withExposedPorts(8080, 9000)
            .waitingFor(
                    Wait.forHttp("/health/ready")
                            .forPort(9000)
                            .withStartupTimeout(Duration.ofMinutes(3)));

    @BeforeAll
    static void setUp() {
        RestAssured.baseURI = "http://" + KEYCLOAK.getHost();
        RestAssured.port = KEYCLOAK.getMappedPort(8080);
    }

    @Test
    void exportsPerRealmClientCountThatFollowsClientsAndRealmDeletion() {
        await().atMost(REFRESH_TIMEOUT).untilAsserted(() -> {
            String metrics = scrape();
            assertThat(clientCount(metrics, "master")).as("master series").isPresent();
            assertThat(lastRefreshTimestamp(metrics)).as("timestamp series").isPresent();
        });

        double firstTimestamp = lastRefreshTimestamp(scrape()).getAsDouble();
        await().atMost(REFRESH_TIMEOUT).untilAsserted(() ->
                assertThat(lastRefreshTimestamp(scrape()).getAsDouble())
                        .as("timestamp advances with each refresh")
                        .isGreaterThan(firstTimestamp));

        given()
                .header("Authorization", "Bearer " + adminAccessToken())
                .contentType(ContentType.JSON)
                .body(Map.of("realm", TEST_REALM, "enabled", true))
                .when()
                .post("/admin/realms")
                .then()
                .statusCode(201);

        await().atMost(REFRESH_TIMEOUT).until(() -> clientCount(scrape(), TEST_REALM).isPresent());
        double baseline = clientCount(scrape(), TEST_REALM).getAsDouble();
        assertThat(baseline).as("a new realm carries built-in clients").isPositive();

        for (int i = 0; i < 3; i++) {
            given()
                    .header("Authorization", "Bearer " + adminAccessToken())
                    .contentType(ContentType.JSON)
                    .body(Map.of("clientId", "count-client-" + i))
                    .when()
                    .post("/admin/realms/" + TEST_REALM + "/clients")
                    .then()
                    .statusCode(201);
        }

        await().atMost(REFRESH_TIMEOUT).untilAsserted(() ->
                assertThat(clientCount(scrape(), TEST_REALM)).hasValue(baseline + 3));

        given()
                .header("Authorization", "Bearer " + adminAccessToken())
                .when()
                .delete("/admin/realms/" + TEST_REALM)
                .then()
                .statusCode(204);

        await().atMost(REFRESH_TIMEOUT).untilAsserted(() -> {
            String metrics = scrape();
            assertThat(clientCount(metrics, TEST_REALM)).as("deleted realm series").isEmpty();
            assertThat(clientCount(metrics, "master")).as("master series").isPresent();
        });
    }

    private static String scrape() {
        return given()
                .port(KEYCLOAK.getMappedPort(9000))
                .when()
                .get("/metrics")
                .then()
                .statusCode(200)
                .extract()
                .asString();
    }

    /**
     * Value of {@code keycloak_bundled_realm_clients{realm="<realmName>"}} in a Prometheus text
     * exposition, if present.
     */
    private static OptionalDouble clientCount(String metrics, String realmName) {
        Pattern line = Pattern.compile(
                "(?m)^" + CLIENTS_METRIC + "\\{([^}]*)\\}\\s+(\\S+)");
        Matcher matcher = line.matcher(metrics);
        while (matcher.find()) {
            if (matcher.group(1).contains("realm=\"" + realmName + "\"")) {
                return OptionalDouble.of(Double.parseDouble(matcher.group(2)));
            }
        }
        return OptionalDouble.empty();
    }

    private static OptionalDouble lastRefreshTimestamp(String metrics) {
        Matcher matcher = Pattern.compile("(?m)^" + TIMESTAMP_METRIC + "(?:\\{[^}]*\\})?\\s+(\\S+)").matcher(metrics);
        return matcher.find() ? OptionalDouble.of(Double.parseDouble(matcher.group(1))) : OptionalDouble.empty();
    }

    /**
     * Same password grant as {@code DcrTestSupport.adminAccessToken()}, but fetched per admin call:
     * the admin-cli token lives 60s, shorter than the worst case of the refresh waits above.
     */
    private static String adminAccessToken() {
        String token = given()
                .contentType(ContentType.URLENC)
                .formParam("grant_type", "password")
                .formParam("client_id", "admin-cli")
                .formParam("username", ADMIN_USER)
                .formParam("password", ADMIN_PASSWORD)
                .when()
                .post("/realms/master/protocol/openid-connect/token")
                .then()
                .statusCode(200)
                .extract()
                .path("access_token");
        assertThat(token).as("admin access_token").isNotBlank();
        return token;
    }
}
