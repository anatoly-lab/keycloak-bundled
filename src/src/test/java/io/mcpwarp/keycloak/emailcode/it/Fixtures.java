package io.mcpwarp.keycloak.emailcode.it;

import io.restassured.RestAssured;
import io.restassured.response.Response;
import org.awaitility.Awaitility;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.Network;
import org.testcontainers.containers.wait.strategy.Wait;

import java.time.Duration;
import java.util.HashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** Containers, settings and checks shared by the email code integration tests. */
final class Fixtures {

    static final String ADMIN = "admin";
    static final String PASSWORD = "Correct-horse-1";

    private static final String IMAGE_REF = System.getProperty("image.ref", "ghcr.io/anatoly-lab/keycloak-bundled:latest");
    /** axllent/mailpit:v1.35.1 */
    private static final String MAILPIT_REF =
            "axllent/mailpit@sha256:1f1a10999bb1ff72519f4d2693b1e08d878dd90f3beeb6abb5ecf1889f960721";

    private Fixtures() {
    }

    @SuppressWarnings("resource")
    static GenericContainer<?> mailpit(Network network) {
        return new GenericContainer<>(MAILPIT_REF)
                .withNetwork(network)
                .withNetworkAliases(EmailCodeRealm.MAIL_HOST)
                .withExposedPorts(8025)
                .waitingFor(Wait.forHttp("/api/v1/info").forPort(8025));
    }

    /** The bundled image; the caller adds the start command. */
    @SuppressWarnings("resource")
    static GenericContainer<?> keycloak(Network network) {
        return new GenericContainer<>(IMAGE_REF)
                .withNetwork(network)
                .withEnv("KC_BOOTSTRAP_ADMIN_USERNAME", ADMIN)
                .withEnv("KC_BOOTSTRAP_ADMIN_PASSWORD", ADMIN)
                .withEnv("KC_HTTP_ACCESS_LOG_ENABLED", "true")
                .withLogConsumer(frame -> System.out.print("[KC] " + frame.getUtf8String()))
                .withExposedPorts(8080, 9000)
                .waitingFor(Wait.forHttp("/health/ready").forPort(9000).withStartupTimeout(Duration.ofMinutes(3)));
    }

    /** Points REST Assured at this Keycloak. */
    static Mailbox connect(GenericContainer<?> keycloak, GenericContainer<?> mailpit) {
        RestAssured.baseURI = "http://" + keycloak.getHost();
        RestAssured.port = keycloak.getMappedPort(8080);
        return new Mailbox("http://" + mailpit.getHost() + ":" + mailpit.getMappedPort(8025));
    }

    /** Defaults except for a one-second resend wait, overridden by name/value pairs. */
    static Map<String, String> settings(String... overrides) {
        Map<String, String> settings = new HashMap<>(Map.of("resendWaitSeconds", "1"));
        for (int i = 0; i < overrides.length; i += 2) {
            settings.put(overrides[i], overrides[i + 1]);
        }
        return settings;
    }

    static void waitForResend() throws InterruptedException {
        Thread.sleep(2_000);
    }

    static void assertPasswordGrantRefused(EmailCodeRealm realm, String email, String password) {
        Response response = realm.passwordGrant(email, password, "openid");
        assertThat(response.statusCode()).isEqualTo(400);
        assertThat(response.<String>path("error")).isEqualTo("invalid_grant");
        assertThat(response.<String>path("error_description")).isEqualTo("Invalid user credentials");
    }

    /** Runs on both databases, because the cleanup locks rows and removes sessions through them. */
    static void assertUnverifiedAccountIsCleanedUp(EmailCodeRealm realm, Mailbox mailbox, GenericContainer<?> keycloak) {
        // Keycloak answers 404 there, but its access log shows that the client was called.
        realm.useBackchannelLogoutUrl("http://localhost:8080/realms/" + realm.name() + "/logout-receiver");
        String email = realm.email("victim");
        String userId = realm.createUser(email, false, PASSWORD);
        realm.linkIdentityProvider(userId, EmailCodeRealm.IDP_ALIAS_LINKED);
        String onlineToken = realm.passwordGrant(email, PASSWORD, "openid").then().statusCode(200).extract().path("refresh_token");
        String offlineToken = realm.passwordGrant(email, PASSWORD, "openid offline_access")
                .then().statusCode(200).extract().path("refresh_token");
        assertThat(realm.offlineSessions(userId)).isNotEmpty();

        Browser browser = Browser.open(realm).submitEmail(email);
        assertThat(realm.list(userId, "credentials")).as("untouched until the code is verified").hasSize(1);
        browser.submitCode(mailbox.code(email, 1)).assertLoggedIn();

        assertThat(realm.userByEmail(email)).containsEntry("id", userId).containsEntry("emailVerified", true);
        assertThat(realm.list(userId, "credentials")).isEmpty();
        assertThat(realm.list(userId, "federated-identity")).isEmpty();
        assertThat(realm.offlineSessions(userId)).isEmpty();
        assertThat(realm.list(userId, "sessions")).as("only the new login").hasSize(1);
        assertThat(realm.refresh(onlineToken).statusCode()).isEqualTo(400);
        assertThat(realm.refresh(offlineToken).statusCode()).isEqualTo(400);
        assertPasswordGrantRefused(realm, email, PASSWORD);
        assertThat(realm.events("VERIFY_EMAIL")).hasSize(1);
        Awaitility.await().atMost(Duration.ofSeconds(15)).untilAsserted(() -> assertThat(keycloak.getLogs())
                .contains("POST /realms/" + realm.name() + "/logout-receiver"));
    }
}
