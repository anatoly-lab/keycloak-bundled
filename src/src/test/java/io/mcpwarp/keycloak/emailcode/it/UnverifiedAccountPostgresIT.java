package io.mcpwarp.keycloak.emailcode.it;

import io.restassured.response.Response;
import org.awaitility.Awaitility;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.testcontainers.containers.Container.ExecResult;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.Network;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.io.IOException;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;

import static io.mcpwarp.keycloak.emailcode.it.Fixtures.PASSWORD;
import static io.mcpwarp.keycloak.emailcode.it.Fixtures.assertPasswordGrantRefused;
import static io.mcpwarp.keycloak.emailcode.it.Fixtures.settings;
import static io.mcpwarp.keycloak.emailcode.it.Fixtures.waitForResend;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * The unverified-account cleanup the way production runs it: {@code start --optimized} on
 * PostgreSQL. Its row locks behave differently from the ones of the start-dev database.
 *
 * <p>Same options as the smoke-test-optimized CI job, but plain HTTP instead of a throwaway
 * certificate, which is a runtime option too.
 */
@Testcontainers
class UnverifiedAccountPostgresIT {

    /** postgres:16, the version of the smoke-test-optimized CI job. */
    private static final String POSTGRES_REF =
            "postgres@sha256:ce81150802644ddfac1db4da9e63be6f2a3818aa6ee98a7a28838aeea65dc37a";
    private static final String DB = "keycloak";
    private static final int LOCK_SECONDS = 15;

    private static final Network NETWORK = Network.newNetwork();

    @Container
    @SuppressWarnings("resource")
    private static final GenericContainer<?> POSTGRES = new GenericContainer<>(POSTGRES_REF)
            .withNetwork(NETWORK)
            .withNetworkAliases("postgres")
            .withEnv("POSTGRES_DB", DB)
            .withEnv("POSTGRES_USER", DB)
            .withEnv("POSTGRES_PASSWORD", "kcpass")
            .withExposedPorts(5432)
            // The image starts the server twice, first only to initialize it.
            .waitingFor(Wait.forLogMessage(".*database system is ready to accept connections.*\\s", 2));

    @Container
    private static final GenericContainer<?> MAILPIT = Fixtures.mailpit(NETWORK);

    @Container
    private static final GenericContainer<?> KEYCLOAK = Fixtures.keycloak(NETWORK)
            .dependsOn(POSTGRES)
            .withEnv("KC_DB_URL_HOST", "postgres")
            .withEnv("KC_DB_URL_DATABASE", DB)
            .withEnv("KC_DB_USERNAME", DB)
            .withEnv("KC_DB_PASSWORD", "kcpass")
            .withEnv("KC_HOSTNAME_STRICT", "false")
            .withEnv("KC_HTTP_ENABLED", "true")
            .withCommand("start", "--optimized");

    private static Mailbox mailbox;

    @BeforeAll
    static void configureClients() {
        mailbox = Fixtures.connect(KEYCLOAK, MAILPIT);
    }

    @Test
    void unverifiedAccount_losesEverythingAStrangerCouldHaveLeft() {
        Fixtures.assertUnverifiedAccountIsCleanedUp(EmailCodeRealm.create("unverified", settings()), mailbox, KEYCLOAK);
    }

    /** Both logins see an unverified account and wait for its row, so they are certain to overlap. */
    @Test
    void simultaneousClaims_verifyOnce_andKeepBothSessions() throws InterruptedException {
        EmailCodeRealm realm = EmailCodeRealm.create("claims", settings());
        String email = realm.email("ann");
        String userId = realm.createUser(email, false, PASSWORD);
        Browser first = Browser.open(realm).submitEmail(email);
        String firstCode = mailbox.code(email, 1);
        waitForResend();
        Browser second = Browser.open(realm).submitEmail(email);
        String secondCode = mailbox.code(email, 2);

        CompletableFuture<String> lock = lockUser(userId);
        CompletableFuture<Browser> firstLogin = CompletableFuture.supplyAsync(() -> first.submitCode(firstCode));
        CompletableFuture<Browser> secondLogin = CompletableFuture.supplyAsync(() -> second.submitCode(secondCode));
        awaitSessions("wait_event_type = 'Lock'", 2);
        assertThat(lock.join()).contains("locked");

        firstLogin.join().assertLoggedIn();
        secondLogin.join().assertLoggedIn();
        assertThat(realm.events("VERIFY_EMAIL")).as("the slower login must find the account verified").hasSize(1);
        assertThat(realm.list(userId, "credentials")).isEmpty();
        assertThat(realm.list(userId, "sessions")).hasSize(2);
        for (Browser browser : List.of(first, second)) {
            assertThat(realm.refresh(realm.refreshToken(browser)).statusCode()).isEqualTo(200);
        }
    }

    /**
     * A request that passed its checks before the cleanup can add a password just after the first
     * pass. A trigger that runs while that pass commits puts a copy of the removed one back.
     */
    @Test
    void credentialAddedWhileTheCleanupRuns_isRemovedToo() {
        EmailCodeRealm realm = EmailCodeRealm.create("straggler", settings());
        String email = realm.email("victim");
        String userId = realm.createUser(email, false, PASSWORD);
        String credentialId = realm.list(userId, "credentials").get(0).get("id").toString();
        sql("""
                create table stragglers (credential_id text);
                create function add_straggler() returns trigger language plpgsql as $$
                begin
                  old.id := gen_random_uuid()::text;
                  insert into credential values (old.*);
                  insert into stragglers values (old.id);
                  return null;
                end $$;
                create constraint trigger straggler after delete on credential
                  deferrable initially deferred for each row when (old.id = '%s')
                  execute function add_straggler();
                """.formatted(credentialId));

        Browser.open(realm).submitEmail(email).submitCode(mailbox.code(email, 1)).assertLoggedIn();

        assertThat(sql("select count(*) from stragglers")).as("the late password was added").isEqualTo("1");
        assertThat(realm.list(userId, "credentials")).isEmpty();
        assertPasswordGrantRefused(realm, email, PASSWORD);
    }

    /**
     * Verifying the email fails three times: twice in the first login, which is refused, and once
     * in the second, whose retry succeeds. A sequence counts because it survives the rollbacks.
     */
    @Test
    void failingSecondPass_isRetried_andOtherwiseLeavesTheAccountUnverified() throws InterruptedException {
        EmailCodeRealm realm = EmailCodeRealm.create("second-pass", settings());
        String email = realm.email("victim");
        String userId = realm.createUser(email, false, PASSWORD);
        sql("""
                create sequence verify_attempts;
                create function fail_verifying() returns trigger language plpgsql as $$
                begin
                  if nextval('verify_attempts') <= 3 then
                    raise exception 'verifying fails on purpose';
                  end if;
                  return new;
                end $$;
                create trigger fail_verifying before update on user_entity
                  for each row when (new.id = '%s' and new.email_verified and not old.email_verified)
                  execute function fail_verifying();
                """.formatted(userId));

        Browser browser = Browser.open(realm).submitEmail(email).submitCode(mailbox.code(email, 1));
        browser.assertNotLoggedIn();
        assertThat(browser.body()).contains("You cannot sign in this way");
        assertThat(realm.user(userId)).containsEntry("emailVerified", false);
        assertThat(realm.events("VERIFY_EMAIL")).isEmpty();
        assertThat(KEYCLOAK.getLogs()).contains("Cleaning up the unverified account " + userId);
        assertThat(sql("select last_value from verify_attempts")).as("tried and retried").isEqualTo("2");

        waitForResend();
        Browser.open(realm).submitEmail(email).submitCode(mailbox.code(email, 2)).assertLoggedIn();
        assertThat(sql("select last_value from verify_attempts")).as("failed once more, then retried").isEqualTo("4");
        assertThat(realm.user(userId)).containsEntry("emailVerified", true);
        assertThat(realm.events("VERIFY_EMAIL")).hasSize(1);
    }

    /** A trigger disables the account while the first pass commits, so the second pass finds it disabled. */
    @Test
    void accountDisabledBetweenThePasses_isRefused_withoutReportingAFailedCleanup() {
        EmailCodeRealm realm = EmailCodeRealm.create("disabled-between", settings());
        String email = realm.email("victim");
        String userId = realm.createUser(email, false, PASSWORD);
        sql("""
                create function disable_user() returns trigger language plpgsql as $$
                begin
                  update user_entity set enabled = false where id = old.user_id;
                  return null;
                end $$;
                create constraint trigger disable_user after delete on credential
                  deferrable initially deferred for each row when (old.user_id = '%s')
                  execute function disable_user();
                """.formatted(userId));

        Browser browser = Browser.open(realm).submitEmail(email).submitCode(mailbox.code(email, 1));

        browser.assertNotLoggedIn();
        assertThat(browser.body()).contains("You cannot sign in this way");
        assertThat(realm.events("LOGIN_ERROR").toString()).contains("user_disabled");
        assertThat(realm.user(userId)).containsEntry("enabled", false).containsEntry("emailVerified", false);
        assertThat(KEYCLOAK.getLogs()).doesNotContain("Cleaning up the unverified account " + userId);
    }

    /**
     * The first request waits for the locked row in the middle of its login. Keycloak redirects
     * the second to the login page. The others come from that page, so at least one of them
     * reaches the authenticator with the used code.
     */
    @Test
    void codeSubmittedAgainWhileTheLoginRuns_isExplained_andLeavesTheLoginAlone() {
        EmailCodeRealm realm = EmailCodeRealm.create("double-submit", settings());
        String email = realm.email("ann");
        String userId = realm.createUser(email, false, PASSWORD);
        Browser browser = Browser.open(realm).submitEmail(email);
        String url = browser.formAction(Browser.CODE_FORM);
        Map<String, String> code = Map.of("code", mailbox.code(email, 1));

        CompletableFuture<String> lock = lockUser(userId);
        CompletableFuture<Response> login = CompletableFuture.supplyAsync(() -> browser.post(url, code));
        awaitSessions("wait_event_type = 'Lock'", 1);
        browser.submit(Browser.CODE_FORM, code).followRedirects().assertNotLoggedIn();
        assertThat(browser.statusCode()).isEqualTo(200);
        assertThat(browser.body()).contains(email).contains("That code has already been used");
        List<Response> again = browser.postInParallel(browser.formAction(Browser.CODE_FORM), code);
        assertThat(again).noneMatch(Browser::isLogin).extracting(Response::statusCode).allMatch(status -> status < 500);
        assertThat(again).anyMatch(response -> response.statusCode() == 200
                && response.getBody().asString().contains("That code has already been used"));
        assertThat(login).as("the first request must still be running").isNotDone();
        assertThat(lock.join()).contains("locked");

        assertThat(Browser.isLogin(login.join())).isTrue();
        assertThat(realm.events("LOGIN")).hasSize(1);
        assertThat(realm.list(userId, "sessions")).hasSize(1);
    }

    /** Holds the user's row for {@link #LOCK_SECONDS} and returns once it is locked. */
    private static CompletableFuture<String> lockUser(String userId) {
        CompletableFuture<String> lock = CompletableFuture.supplyAsync(() -> sql(
                "select 'locked' from user_entity where id = '" + userId + "' for update; select pg_sleep(" + LOCK_SECONDS + ")"));
        awaitSessions("wait_event = 'PgSleep'", 1);
        return lock;
    }

    private static void awaitSessions(String condition, int count) {
        Awaitility.await().atMost(Duration.ofSeconds(LOCK_SECONDS - 3)).until(() ->
                sql("select count(*) from pg_stat_activity where " + condition).equals(Integer.toString(count)));
    }

    private static String sql(String statements) {
        try {
            ExecResult result = POSTGRES.execInContainer(
                    "psql", "-U", DB, "-d", DB, "-v", "ON_ERROR_STOP=1", "-qAt", "-c", statements);
            assertThat(result.getExitCode()).as(result.getStderr()).isZero();
            return result.getStdout().trim();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }
}
