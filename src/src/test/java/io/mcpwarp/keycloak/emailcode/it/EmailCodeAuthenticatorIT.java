package io.mcpwarp.keycloak.emailcode.it;

import io.restassured.response.Response;
import org.awaitility.Awaitility;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.keycloak.models.utils.TimeBasedOTP;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.Network;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.stream.IntStream;

import static io.mcpwarp.keycloak.emailcode.it.Fixtures.PASSWORD;
import static io.mcpwarp.keycloak.emailcode.it.Fixtures.assertPasswordGrantRefused;
import static io.mcpwarp.keycloak.emailcode.it.Fixtures.settings;
import static io.mcpwarp.keycloak.emailcode.it.Fixtures.waitForResend;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * End-to-end tests of the email code login against the bundled image ({@code -Dimage.ref}, see
 * {@code RememberMeAuthenticatorIT}) with a Mailpit container as the mail server. Each test uses
 * its own realm.
 */
@Testcontainers
class EmailCodeAuthenticatorIT {

    private static final String ROLE = "password-login";
    /** Nothing listens here, so a delivery fails at once. */
    private static final int DEAD_PORT = 1;

    private static final Network NETWORK = Network.newNetwork();

    @Container
    private static final GenericContainer<?> MAILPIT = Fixtures.mailpit(NETWORK);

    @Container
    private static final GenericContainer<?> KEYCLOAK = Fixtures.keycloak(NETWORK)
            .withEnv("KC_HEALTH_ENABLED", "true")
            .withCommand("start-dev");

    private static Mailbox mailbox;

    @BeforeAll
    static void configureClients() {
        mailbox = Fixtures.connect(KEYCLOAK, MAILPIT);
    }

    // ---- codes ------------------------------------------------------------

    @Test
    void knownUser_logsInWithCode_andGetsPersistentCookie() {
        EmailCodeRealm realm = EmailCodeRealm.create("known", settings());
        String email = realm.email("ann");
        realm.createUser(email, true, null);

        Browser browser = Browser.open(realm);
        browser.assertOnEmailScreen();
        assertThat(browser.body()).as("social login button").contains("id=\"social-" + EmailCodeRealm.IDP_ALIAS + "\"");

        browser.submitEmail("  " + email.toUpperCase() + " ").assertOnCodeScreen();
        browser.assertNotLoggedIn();
        browser.submitCode(mailbox.code(email, 1)).assertLoggedIn();

        assertThat(browser.identityCookieMaxAge())
                .as("remember-me in the same subflow must make the cookie persistent")
                .isBetween(EmailCodeRealm.REMEMBER_ME_MAX_AGE_SECONDS - 60, EmailCodeRealm.REMEMBER_ME_MAX_AGE_SECONDS);
        assertThat(realm.events("LOGIN")).hasSize(1);
        assertThat(realm.events("REGISTER")).isEmpty();
    }

    @Test
    void unknownEmail_creationOn_createsVerifiedAccountOnlyAfterTheCode() {
        EmailCodeRealm realm = EmailCodeRealm.create("create-on", settings("createAccounts", "true"));
        String email = realm.email("new");

        Browser browser = Browser.open(realm).submitEmail(email);
        browser.assertOnCodeScreen();
        String code = mailbox.code(email, 1);
        assertThat(realm.usersByEmail(email)).as("no account before the code").isEmpty();

        browser.submitCode(code).assertLoggedIn();

        Map<String, Object> user = realm.userByEmail(email);
        assertThat(user).containsEntry("emailVerified", true).containsEntry("enabled", true).containsEntry("username", email);
        assertThat(realm.list(user.get("id").toString(), "role-mappings/realm"))
                .extracting(role -> role.get("name")).contains("default-roles-" + realm.name());
        assertThat(realm.events("REGISTER")).hasSize(1);
    }

    @Test
    void unknownEmail_creationOff_looksLikeAKnownOneAndSendsNothing() {
        EmailCodeRealm realm = EmailCodeRealm.create("create-off", settings());
        String known = realm.email("known");
        String unknown = realm.email("ghost");
        realm.createUser(known, true, null);

        Browser knownBrowser = Browser.open(realm).submitEmail(known);
        Browser unknownBrowser = Browser.open(realm).submitEmail(unknown);

        unknownBrowser.assertOnCodeScreen();
        assertThat(unknownBrowser.statusCode()).isEqualTo(knownBrowser.statusCode());
        assertThat(unknownBrowser.comparableBody(unknown)).isEqualTo(knownBrowser.comparableBody(known));

        String wrong = differentFrom(mailbox.code(known, 1));
        knownBrowser.submitCode(wrong);
        unknownBrowser.submitCode(wrong);
        assertThat(unknownBrowser.comparableBody(unknown)).isEqualTo(knownBrowser.comparableBody(known));

        mailbox.assertStaysAt(unknown, 0);
        assertThat(realm.usersByEmail(unknown)).isEmpty();
    }

    @Test
    void wrongCode_isRejected_andTheRightOneStillWorks() {
        EmailCodeRealm realm = EmailCodeRealm.create("wrong", settings());
        String email = realm.email("ann");
        realm.createUser(email, true, null);

        Browser browser = Browser.open(realm).submitEmail(email);
        String code = mailbox.code(email, 1);

        browser.submitCode(differentFrom(code));
        browser.assertNotLoggedIn();
        browser.assertOnCodeScreen();
        browser.submitCode("not a code").assertNotLoggedIn();
        assertThat(realm.events("LOGIN_ERROR").toString()).contains("invalid_code").doesNotContain(code);

        browser.submitCode(code).assertLoggedIn();
    }

    @Test
    void expiredCode_isRejected() throws InterruptedException {
        EmailCodeRealm realm = EmailCodeRealm.create("expired", settings("codeLifetimeSeconds", "30"));
        String email = realm.email("ann");
        realm.createUser(email, true, null);

        Browser browser = Browser.open(realm).submitEmail(email);
        String code = mailbox.code(email, 1);
        Thread.sleep(31_000);

        browser.submitCode(code).assertNotLoggedIn();
        browser.assertOnCodeScreen();
    }

    @Test
    void usedCode_doesNotWorkInAnotherLogin() throws InterruptedException {
        EmailCodeRealm realm = EmailCodeRealm.create("reused", settings());
        String email = realm.email("ann");
        realm.createUser(email, true, null);

        Browser first = Browser.open(realm).submitEmail(email);
        String used = mailbox.code(email, 1);
        first.submitCode(used).assertLoggedIn();

        waitForResend();
        Browser second = Browser.open(realm).submitEmail(email);
        String fresh = mailbox.code(email, 2);
        if (!fresh.equals(used)) {
            second.submitCode(used).assertNotLoggedIn();
        }
        second.submitCode(fresh).assertLoggedIn();
    }

    @Test
    void resentCode_replacesTheOldOne() throws InterruptedException {
        EmailCodeRealm realm = EmailCodeRealm.create("replaced", settings());
        String email = realm.email("ann");
        realm.createUser(email, true, null);

        Browser browser = Browser.open(realm).submitEmail(email);
        String old = mailbox.code(email, 1);
        waitForResend();
        browser.resend().assertOnCodeScreen();
        String fresh = mailbox.code(email, 2);

        if (!fresh.equals(old)) {
            browser.submitCode(old).assertNotLoggedIn();
        }
        browser.submitCode(fresh).assertLoggedIn();
    }

    @Test
    void codeOfTheFirstEmail_doesNotWorkAfterChangingTheEmail() {
        EmailCodeRealm realm = EmailCodeRealm.create("changed", settings());
        String first = realm.email("ann");
        String second = realm.email("bob");
        String firstId = realm.createUser(first, true, null);
        String secondId = realm.createUser(second, true, null);

        Browser browser = Browser.open(realm).submitEmail(first);
        String firstCode = mailbox.code(first, 1);
        browser.submit(Browser.CHANGE_FORM, Map.of("changeEmail", "true")).assertOnEmailScreen();
        browser.submitEmail(second).assertOnCodeScreen();
        String secondCode = mailbox.code(second, 1);

        if (!firstCode.equals(secondCode)) {
            browser.submitCode(firstCode).assertNotLoggedIn();
            browser.assertOnCodeScreen();
        }
        browser.submitCode(secondCode).assertLoggedIn();
        assertThat(realm.list(firstId, "sessions")).isEmpty();
        assertThat(realm.list(secondId, "sessions")).hasSize(1);
    }

    /**
     * Whether a loser reaches the used code is up to timing here. {@code UnverifiedAccountPostgresIT}
     * holds the login open to make sure of it.
     */
    @Test
    void sameCodeSubmittedInParallel_logsInOnce() {
        EmailCodeRealm realm = EmailCodeRealm.create("parallel", settings("maxTries", "10"));
        String email = realm.email("ann");
        String userId = realm.createUser(email, true, null);

        Browser browser = Browser.open(realm).submitEmail(email);
        String url = browser.formAction(Browser.CODE_FORM);
        Map<String, String> code = Map.of("code", mailbox.code(email, 1));
        List<Response> responses = browser.postInParallel(url, code);

        assertThat(responses).extracting(Response::statusCode).allMatch(status -> status < 500);
        assertThat(responses).filteredOn(Browser::isLogin).hasSize(1);
        assertThat(realm.events("LOGIN")).hasSize(1);
        assertThat(realm.list(userId, "sessions")).hasSize(1);
    }

    /** README layout for a second factor. The OTP screen leaves the login open after the code was used. */
    @Test
    void secondFactor_isAskedAfterTheCode_andAReplayedCodeDoesNotSkipIt() {
        EmailCodeRealm realm = EmailCodeRealm.createWithSecondFactor("second-factor", settings());
        String withOtp = realm.email("ann");
        String withoutOtp = realm.email("bob");
        String secret = "a-shared-secret-for-tests";
        realm.createUserWithOtp(withOtp, secret);
        realm.createUser(withoutOtp, true, null);

        Browser browser = Browser.open(realm).submitEmail(withOtp);
        String tabId = browser.tabId();
        String codeUrl = browser.formAction(Browser.CODE_FORM);
        String code = mailbox.code(withOtp, 1);
        browser.submitCode(code).assertNotLoggedIn();
        assertThat(browser.hasForm(Browser.OTP_FORM)).as(browser.body()).isTrue();

        assertThat(Browser.isLogin(browser.post(codeUrl, Map.of("code", code)))).isFalse();
        assertThat(realm.events("LOGIN")).isEmpty();

        browser.openLoginAction("authenticate", tabId);
        assertThat(browser.hasForm(Browser.OTP_FORM)).as(browser.body()).isTrue();
        browser.submit(Browser.OTP_FORM, Map.of("otp", new TimeBasedOTP().generateTOTP(secret))).assertLoggedIn();
        assertThat(browser.identityCookieMaxAge()).as("remember-me still runs").isGreaterThan(0);

        Browser.open(realm).submitEmail(withoutOtp).submitCode(mailbox.code(withoutOtp, 1)).assertLoggedIn();
    }

    // ---- limits -----------------------------------------------------------

    @Test
    void wrongGuesses_addUpAcrossCodesAndLogins_andBlockOnlyThatEmail() throws InterruptedException {
        EmailCodeRealm realm = EmailCodeRealm.create("failures", settings("failuresPerDay", "3"));
        String email = realm.email("ann");
        String other = realm.email("bob");
        realm.createUser(email, true, null);
        realm.createUser(other, true, null);

        Browser first = Browser.open(realm).submitEmail(email);
        String firstCode = mailbox.code(email, 1);
        first.submitCode(differentFrom(firstCode)).submitCode(differentFrom(firstCode));
        waitForResend();
        Browser second = Browser.open(realm).submitEmail(email);
        String secondCode = mailbox.code(email, 2);
        second.submitCode(differentFrom(secondCode));
        assertThat(second.body()).contains("That code is not correct");

        first.submitCode(firstCode).assertNotLoggedIn();
        assertThat(first.body()).contains("Too many attempts");
        second.submitCode(secondCode).assertNotLoggedIn();
        assertThat(second.body()).contains("Too many attempts");
        waitForResend();
        Browser third = Browser.open(realm).submitEmail(email);
        third.assertOnEmailScreen();
        assertThat(third.body()).contains("Too many attempts");
        mailbox.assertStaysAt(email, 2);
        assertThat(realm.events("LOGIN_ERROR").toString()).contains("slow_down");

        Browser.open(realm).submitEmail(other).submitCode(mailbox.code(other, 1)).assertLoggedIn();
    }

    @Test
    void rightCodeOnTheLastGuess_logsIn_andCostsNothing_butEarlierGuessesStillCount() throws InterruptedException {
        EmailCodeRealm realm = EmailCodeRealm.create("last-guess", settings("failuresPerDay", "2"));
        String email = realm.email("ann");
        realm.createUser(email, true, null);

        Browser first = Browser.open(realm).submitEmail(email);
        String firstCode = mailbox.code(email, 1);
        first.submitCode(differentFrom(firstCode)).assertNotLoggedIn();
        first.submitCode(firstCode).assertLoggedIn();

        waitForResend();
        Browser.open(realm).submitEmail(email).submitCode(mailbox.code(email, 2)).assertLoggedIn();

        waitForResend();
        Browser third = Browser.open(realm).submitEmail(email);
        String thirdCode = mailbox.code(email, 3);
        third.submitCode(differentFrom(thirdCode)).assertNotLoggedIn();
        assertThat(third.body()).contains("That code is not correct");
        third.submitCode(thirdCode).assertNotLoggedIn();
        assertThat(third.body()).contains("Too many attempts");
    }

    @Test
    void wrongGuessesInParallel_acrossLogins_neverExceedTheDailyLimit() throws InterruptedException {
        EmailCodeRealm realm = EmailCodeRealm.create("parallel-guesses", settings("failuresPerDay", "2"));
        String email = realm.email("ann");
        realm.createUser(email, true, null);
        List<Browser> browsers = new ArrayList<>();
        List<String> wrongCodes = new ArrayList<>();
        for (int login = 1; login <= 4; login++) {
            browsers.add(Browser.open(realm).submitEmail(email));
            wrongCodes.add(differentFrom(mailbox.code(email, login)));
            waitForResend();
        }

        List<CompletableFuture<Browser>> guesses = IntStream.range(0, browsers.size())
                .mapToObj(i -> CompletableFuture.supplyAsync(() -> browsers.get(i).submitCode(wrongCodes.get(i))))
                .toList();
        List<String> pages = guesses.stream().map(guess -> guess.join().body()).toList();

        assertThat(pages).filteredOn(page -> page.contains("That code is not correct")).hasSize(2);
        assertThat(pages).filteredOn(page -> page.contains("Too many attempts")).hasSize(2);
    }

    @Test
    void codesGetLonger_afterManyWrongGuesses_andStayLongAfterACodeLogin()throws InterruptedException {
        EmailCodeRealm realm = EmailCodeRealm.create("long-codes", settings("failuresBeforeLongCodes", "2"));
        String email = realm.email("ann");
        realm.createUser(email, true, null);
        Browser guesser = Browser.open(realm).submitEmail(email);
        String guessed = mailbox.code(email, 1);
        waitForResend();
        Browser old = Browser.open(realm).submitEmail(email);
        String oldCode = mailbox.code(email, 2);
        assertThat(oldCode).hasSize(6);

        guesser.submitCode(differentFrom(guessed)).submitCode(differentFrom(guessed));

        old.submitCode(oldCode).assertNotLoggedIn();
        assertThat(old.body()).as("a short code from before the limit").contains("Too many wrong codes");
        waitForResend();
        old.resend().assertOnCodeScreen();
        String longCode = mailbox.code(email, 3);
        assertThat(longCode).hasSize(10);
        old.submitCode(differentFrom(longCode)).assertNotLoggedIn();
        assertThat(old.body()).contains("That code is not correct");
        old.submitCode(longCode).assertLoggedIn();

        waitForResend();
        Browser next = Browser.open(realm).submitEmail(email);
        String stillLong = mailbox.code(email, 4);
        assertThat(stillLong).hasSize(10);
        next.submitCode(stillLong).assertLoggedIn();
    }

    /** Runs four emails through every limit side by side and compares the pages after each step. */
    @Test
    void limits_lookTheSameForKnownUnknownDisabledAndLockedEmails() throws InterruptedException {
        EmailCodeRealm realm = EmailCodeRealm.create("parity",
                settings("failuresPerDay", "3", "failuresBeforeLongCodes", "2"));
        String known = realm.email("known");
        String disabled = realm.email("disabled");
        String locked = realm.email("locked");
        List<String> emails = List.of(known, realm.email("ghost"), disabled, locked);
        realm.createUser(known, true, null);
        realm.setEnabled(realm.createUser(disabled, true, null), false);
        String lockedId = realm.createUser(locked, true, PASSWORD);
        realm.update(Map.of("bruteForceProtected", true, "failureFactor", 1, "waitIncrementSeconds", 600,
                "maxFailureWaitSeconds", 900));
        assertPasswordGrantRefused(realm, locked, "wrong");
        realm.awaitBruteForceLock(lockedId);

        List<Browser> browsers = emails.stream().map(email -> Browser.open(realm).submitEmail(email)).toList();
        assertSamePages(browsers, emails, "Enter your code");
        String wrong = differentFrom(mailbox.code(known, 1));
        for (String expected : List.of("That code is not correct", "That code is not correct", "Too many wrong codes")) {
            browsers.forEach(browser -> browser.submitCode(wrong));
            assertSamePages(browsers, emails, expected);
        }
        waitForResend();
        browsers.forEach(Browser::resend);
        assertSamePages(browsers, emails, "Enter your code");
        assertThat(mailbox.code(known, 2)).hasSize(10);
        for (String expected : List.of("That code is not correct", "Too many attempts")) {
            browsers.forEach(browser -> browser.submitCode(wrong));
            assertSamePages(browsers, emails, expected);
        }
        browsers.forEach(Browser::resend);
        assertSamePages(browsers, emails, "Too many attempts");

        for (String email : emails.subList(1, emails.size())) {
            assertThat(mailbox.ids(email)).as(email).isEmpty();
        }
    }

    private static void assertSamePages(List<Browser> browsers, List<String> emails, String expected) {
        String first = browsers.get(0).comparableBody(emails.get(0));
        assertThat(first).contains(expected);
        for (int i = 1; i < browsers.size(); i++) {
            assertThat(browsers.get(i).statusCode()).as(emails.get(i)).isEqualTo(browsers.get(0).statusCode());
            assertThat(browsers.get(i).comparableBody(emails.get(i))).as(emails.get(i)).isEqualTo(first);
        }
    }

    @Test
    void resendWait_blocksASecondCode_butKeepsTheFirstUsable() {
        EmailCodeRealm realm = EmailCodeRealm.create("wait", settings("resendWaitSeconds", "600"));
        String email = realm.email("ann");
        realm.createUser(email, true, null);

        Browser browser = Browser.open(realm).submitEmail(email);
        String code = mailbox.code(email, 1);
        browser.resend().assertOnCodeScreen();
        assertThat(browser.body()).contains("before requesting another");

        Browser other = Browser.open(realm).submitEmail(email);
        other.assertOnEmailScreen();
        assertThat(other.body()).contains("before requesting another");

        mailbox.assertStaysAt(email, 1);
        browser.submitCode(code).assertLoggedIn();
    }

    @Test
    void tryCap_stopsEvenTheRightCode_andARestartedLoginDoesNotReviveIt() {
        EmailCodeRealm realm = EmailCodeRealm.create("tries", settings("maxTries", "2", "resendWaitSeconds", "600"));
        String email = realm.email("ann");
        realm.createUser(email, true, null);

        Browser browser = Browser.open(realm).submitEmail(email);
        String code = mailbox.code(email, 1);
        browser.submitCode(differentFrom(code)).submitCode(differentFrom(code));

        browser.submitCode(code).assertNotLoggedIn();
        assertThat(browser.body()).contains("Too many wrong codes");

        browser.openLogin().submitEmail(email).assertOnEmailScreen();
        browser.assertNotLoggedIn();
        mailbox.assertStaysAt(email, 1);
    }

    @Test
    void dailyCap_survivesRestartedLogins() throws InterruptedException {
        EmailCodeRealm realm = EmailCodeRealm.create("daily", settings("codesPerDay", "2"));
        String email = realm.email("ann");
        realm.createUser(email, true, null);

        for (int sent = 1; sent <= 2; sent++) {
            Browser.open(realm).submitEmail(email).assertOnCodeScreen();
            mailbox.code(email, sent);
            waitForResend();
        }

        Browser third = Browser.open(realm).submitEmail(email);
        third.assertOnEmailScreen();
        assertThat(third.body()).contains("Too many attempts");
        mailbox.assertStaysAt(email, 2);
    }

    @Test
    void failedDelivery_looksNormal_andStillCounts() throws InterruptedException {
        EmailCodeRealm realm = EmailCodeRealm.create("undelivered", settings("codesPerDay", "1"));
        String email = realm.email("ann");
        realm.createUser(email, true, null);
        realm.useSmtpPort(DEAD_PORT);

        Browser browser = Browser.open(realm).submitEmail(email);
        browser.assertOnCodeScreen();
        Awaitility.await().atMost(Duration.ofSeconds(20)).untilAsserted(() ->
                assertThat(realm.events("LOGIN_ERROR").toString()).contains("email_send_failed"));

        realm.useSmtpPort(EmailCodeRealm.SMTP_PORT);
        waitForResend();
        browser.resend().assertOnCodeScreen();
        assertThat(browser.body()).as("an unknown email would be told the same").contains("Too many attempts");
        mailbox.assertStaysAt(email, 0);
    }

    // ---- reset credentials ------------------------------------------------

    /** The reset page sets the user, but only for a known email. The login must not show that. */
    @Test
    void returningFromResetCredentials_looksTheSameForKnownAndUnknownEmails() {
        EmailCodeRealm realm = EmailCodeRealm.create("reset", settings());
        realm.update(Map.of("resetPasswordAllowed", true));
        String known = realm.email("known");
        String unknown = realm.email("ghost");
        realm.createUser(known, true, PASSWORD);

        assertSameAfterReset(Browser.open(realm), known, Browser.open(realm), unknown);
        assertSameAfterReset(
                Browser.open(realm).submitEmail(known), known, Browser.open(realm).submitEmail(unknown), unknown);
    }

    private static void assertSameAfterReset(Browser knownBrowser, String known, Browser unknownBrowser, String unknown) {
        knownBrowser.visitResetCredentials(known).assertOnEmailScreen();
        unknownBrowser.visitResetCredentials(unknown).assertOnEmailScreen();
        assertThat(unknownBrowser.statusCode()).isEqualTo(knownBrowser.statusCode());
        assertThat(unknownBrowser.comparableBody(unknown)).isEqualTo(knownBrowser.comparableBody(known));
    }

    // ---- re-authentication ------------------------------------------------

    @Test
    void reauthentication_verifiedUser_onlyWithTheirOwnEmail() throws InterruptedException {
        EmailCodeRealm realm = EmailCodeRealm.create("reauth", settings("createAccounts", "true"));
        String email = realm.email("ann");
        String other = realm.email("bob");
        String userId = realm.createUser(email, true, null);
        realm.createUser(other, true, null);
        Browser browser = Browser.open(realm).submitEmail(email).submitCode(mailbox.code(email, 1));
        browser.assertLoggedIn();
        Thread.sleep(3_000);

        browser.openLogin(Map.of("max_age", "1")).assertOnEmailScreen();
        for (String refused : List.of(other, realm.email("new"))) {
            browser.submitEmail(refused).assertOnEmailScreen();
            assertThat(browser.body()).contains("You cannot sign in this way");
            mailbox.assertStaysAt(refused, 0);
        }
        assertThat(realm.events("LOGIN_ERROR").toString()).contains("different_user_authenticating");
        assertThat(realm.usersByEmail(realm.email("new"))).isEmpty();

        browser.submitEmail("").assertOnCodeScreen();
        browser.submitCode(mailbox.code(email, 2)).assertLoggedIn();
        assertThat(realm.refresh(realm.refreshToken(browser)).statusCode()).isEqualTo(200);
        assertThat(realm.list(userId, "sessions")).hasSize(1);
    }

    /** The session being renewed may be a stranger's, so its old tokens must die with it. */
    @Test
    void reauthentication_unverifiedUser_replacesTheSession() throws InterruptedException {
        EmailCodeRealm realm = EmailCodeRealm.create("reauth-unverified", settings());
        String email = realm.email("ann");
        String userId = realm.createUser(email, true, null);
        Browser browser = Browser.open(realm).submitEmail(email).submitCode(mailbox.code(email, 1));
        String oldToken = realm.refreshToken(browser);
        realm.updateUser(userId, Map.of("emailVerified", false));
        waitForResend();

        browser.openLogin(Map.of("prompt", "login")).assertOnEmailScreen();
        browser.submitEmail("").assertOnCodeScreen();
        browser.submitCode(mailbox.code(email, 2)).assertLoggedIn();
        String newToken = realm.refreshToken(browser);

        assertThat(realm.refresh(oldToken).statusCode()).isEqualTo(400);
        assertThat(realm.refresh(newToken).statusCode()).isEqualTo(200);
        assertThat(realm.list(userId, "sessions")).hasSize(1);
        assertThat(realm.user(userId)).containsEntry("emailVerified", true);
        assertThat((Integer) realm.user(userId).get("notBefore")).as("must survive the rest of the login").isPositive();

        browser.openLogin().assertLoggedIn();
    }

    @Test
    void reauthentication_passwordRoleUser_asksForThePassword() {
        EmailCodeRealm realm = EmailCodeRealm.create("reauth-role", settings("passwordRole", ROLE));
        String email = realm.email("admin");
        String userId = realm.createUser(email, true, PASSWORD);
        realm.createRole(ROLE);
        realm.grantRole(userId, ROLE);
        Browser browser = Browser.open(realm).submitEmail(email).submitPassword(PASSWORD);
        browser.assertLoggedIn();

        browser.openLogin(Map.of("prompt", "login")).assertOnEmailScreen();
        browser.submitEmail("");
        assertThat(browser.hasForm(Browser.PASSWORD_FORM)).as(browser.body()).isTrue();
        browser.submitPassword("wrong");
        assertThat(browser.hasForm(Browser.PASSWORD_FORM)).as(browser.body()).isTrue();
        browser.submitPassword(PASSWORD).assertLoggedIn();

        assertThat(realm.refresh(realm.refreshToken(browser)).statusCode()).isEqualTo(200);
        mailbox.assertStaysAt(email, 0);
    }

    @Test
    void reauthentication_userWithoutAnEmail_isRefused() {
        EmailCodeRealm realm = EmailCodeRealm.create("reauth-no-email", settings());
        String email = realm.email("ann");
        String userId = realm.createUser(email, true, null);
        Browser browser = Browser.open(realm).submitEmail(email).submitCode(mailbox.code(email, 1));
        browser.assertLoggedIn();
        realm.updateUser(userId, Map.of("email", ""));

        browser.openLogin(Map.of("prompt", "login"));

        assertThat(browser.hasForm(Browser.EMAIL_FORM)).isFalse();
        assertThat(browser.body()).contains("You cannot sign in this way");
        assertThat(realm.events("LOGIN_ERROR").toString()).contains("invalid_email");
    }

    // ---- password role ----------------------------------------------------

    @Test
    void roleUser_logsInWithPassword_andNeverGetsACode() {
        EmailCodeRealm realm = EmailCodeRealm.create("role", settings("passwordRole", ROLE));
        String email = realm.email("admin");
        String userId = realm.createUser(email, true, PASSWORD);
        realm.createRole(ROLE);
        realm.grantRoleThroughGroup(userId, ROLE);

        Browser browser = Browser.open(realm).submitEmail(email);
        assertThat(browser.hasForm(Browser.PASSWORD_FORM)).as(browser.body()).isTrue();
        assertThat(browser.hasForm(Browser.CODE_FORM)).isFalse();

        browser.submitPassword(PASSWORD).assertLoggedIn();
        assertThat(browser.identityCookieMaxAge()).isGreaterThan(0);
        mailbox.assertStaysAt(email, 0);
    }

    @Test
    void passwordRoute_failsClosed() {
        EmailCodeRealm realm = EmailCodeRealm.create("closed", settings("passwordRole", ROLE));
        String email = realm.email("admin");
        String userId = realm.createUser(email, true, PASSWORD);
        realm.createRole(ROLE);
        realm.grantRole(userId, ROLE);

        Browser browser = Browser.open(realm).submitEmail(email);
        browser.assertNotLoggedIn();
        for (Map<String, String> attempt : List.of(
                Map.<String, String>of(),
                Map.of("password", ""),
                Map.of("password", "wrong"),
                Map.of("code", "123456"),
                Map.of("resend", "true"))) {
            browser.submit(Browser.PASSWORD_FORM, attempt).assertNotLoggedIn();
            assertThat(browser.hasForm(Browser.PASSWORD_FORM)).as("after posting %s", attempt.keySet()).isTrue();
        }
        browser.openLogin().assertNotLoggedIn();
        mailbox.assertStaysAt(email, 0);
    }

    @Test
    void passwordRoute_countsFailuresAndHonoursTheBruteForceLock() {
        EmailCodeRealm realm = EmailCodeRealm.create("lock", settings("passwordRole", ROLE));
        String email = realm.email("admin");
        String userId = realm.createUser(email, true, PASSWORD);
        realm.createRole(ROLE);
        realm.grantRole(userId, ROLE);
        realm.update(Map.of("bruteForceProtected", true, "failureFactor", 2, "waitIncrementSeconds", 600,
                "maxFailureWaitSeconds", 900));

        Browser browser = Browser.open(realm).submitEmail(email).submitPassword("wrong");
        Awaitility.await().atMost(Duration.ofSeconds(15)).untilAsserted(() ->
                assertThat(realm.passwordFailures(userId)).isEqualTo(1));
        browser.submitPassword("still wrong");
        realm.awaitBruteForceLock(userId);
        browser.submitPassword(PASSWORD).assertNotLoggedIn();
    }

    @Test
    void missingPasswordRole_isRefused() {
        EmailCodeRealm realm = EmailCodeRealm.create("role-missing", settings("passwordRole", "no-such-role"));

        Browser browser = Browser.open(realm);

        assertThat(browser.statusCode()).isEqualTo(400);
        assertThat(browser.hasForm(Browser.EMAIL_FORM)).isFalse();
        assertThat(browser.body()).contains("Email sign-in is not available");
        assertThat(realm.events("LOGIN_ERROR").toString()).contains("invalid_config");
    }

    @Test
    void userWithoutTheRole_cannotUseTheirStoredPassword() {
        EmailCodeRealm realm = EmailCodeRealm.create("no-role", settings("passwordRole", ROLE));
        String email = realm.email("ann");
        realm.createRole(ROLE);
        realm.createUser(email, true, PASSWORD);

        Browser browser = Browser.open(realm);
        browser.submit(Browser.EMAIL_FORM, Map.of("email", email, "username", email, "password", PASSWORD));
        browser.assertOnCodeScreen();
        assertThat(browser.hasForm(Browser.PASSWORD_FORM)).isFalse();
        browser.submit(Browser.CODE_FORM, Map.of("username", email, "password", PASSWORD)).assertNotLoggedIn();
        browser.assertOnCodeScreen();
    }

    // ---- existing accounts ------------------------------------------------

    @Test
    void unverifiedAccount_losesEverythingAStrangerCouldHaveLeft() {
        Fixtures.assertUnverifiedAccountIsCleanedUp(EmailCodeRealm.create("unverified", settings()), mailbox, KEYCLOAK);
    }

    @Test
    void unverifiedAccount_losesItsConsents() throws InterruptedException {
        EmailCodeRealm realm = EmailCodeRealm.create("consents", settings());
        realm.requireConsent();
        String email = realm.email("victim");
        String userId = realm.createUser(email, true, null);
        Browser.open(realm).submitEmail(email).submitCode(mailbox.code(email, 1)).followRedirects()
                .acceptConsent().assertLoggedIn();
        assertThat(realm.list(userId, "consents")).hasSize(1);
        realm.updateUser(userId, Map.of("emailVerified", false));
        waitForResend();

        Browser browser = Browser.open(realm).submitEmail(email).submitCode(mailbox.code(email, 2)).followRedirects();

        browser.assertOnConsentScreen();
        assertThat(realm.list(userId, "consents")).isEmpty();
    }

    @Test
    void verifiedAccount_keepsCredentialsLinksAndSessions() {
        EmailCodeRealm realm = EmailCodeRealm.create("verified", settings());
        String email = realm.email("ann");
        String userId = realm.createUser(email, true, PASSWORD);
        realm.linkIdentityProvider(userId, EmailCodeRealm.IDP_ALIAS_LINKED);
        String token = realm.passwordGrant(email, PASSWORD, "openid offline_access")
                .then().statusCode(200).extract().path("refresh_token");

        Browser.open(realm).submitEmail(email).submitCode(mailbox.code(email, 1)).assertLoggedIn();

        assertThat(realm.list(userId, "credentials")).hasSize(1);
        assertThat(realm.list(userId, "federated-identity")).hasSize(1);
        assertThat(realm.refresh(token).statusCode()).isEqualTo(200);
    }

    @Test
    void disabledUser_seesTheCodeScreenButGetsNoCode() {
        EmailCodeRealm realm = EmailCodeRealm.create("disabled", settings("createAccounts", "true"));
        String email = realm.email("gone");
        realm.setEnabled(realm.createUser(email, true, null), false);

        Browser.open(realm).submitEmail(email).assertOnCodeScreen();
        mailbox.assertStaysAt(email, 0);
    }

    @Test
    void userDisabledAfterTheCodeWasSent_isRefused() {
        EmailCodeRealm realm = EmailCodeRealm.create("disabled-late", settings());
        String email = realm.email("gone");
        String userId = realm.createUser(email, true, null);

        Browser browser = Browser.open(realm).submitEmail(email);
        String code = mailbox.code(email, 1);
        realm.setEnabled(userId, false);

        browser.submitCode(code).assertNotLoggedIn();
        assertThat(browser.body()).contains("You cannot sign in this way");
        assertThat(realm.events("LOGIN_ERROR").toString()).contains("user_disabled");
    }

    @Test
    void bruteForceLockedUser_seesTheCodeScreenButGetsNoCode() {
        EmailCodeRealm realm = EmailCodeRealm.create("locked", settings());
        String email = realm.email("ann");
        String userId = realm.createUser(email, true, PASSWORD);
        realm.update(Map.of("bruteForceProtected", true, "failureFactor", 1, "waitIncrementSeconds", 600,
                "maxFailureWaitSeconds", 900));
        assertPasswordGrantRefused(realm, email, "wrong");
        realm.awaitBruteForceLock(userId);
        assertPasswordGrantRefused(realm, email, PASSWORD);

        Browser.open(realm).submitEmail(email).assertOnCodeScreen();
        mailbox.assertStaysAt(email, 0);
    }

    @Test
    void simultaneousFirstLogins_shareOneAccount() throws InterruptedException {
        EmailCodeRealm realm = EmailCodeRealm.create("race", settings("createAccounts", "true"));
        String email = realm.email("new");
        Browser first = Browser.open(realm).submitEmail(email);
        String firstCode = mailbox.code(email, 1);
        waitForResend();
        Browser second = Browser.open(realm).submitEmail(email);
        String secondCode = mailbox.code(email, 2);

        CompletableFuture<Browser> firstLogin = CompletableFuture.supplyAsync(() -> first.submitCode(firstCode));
        CompletableFuture<Browser> secondLogin = CompletableFuture.supplyAsync(() -> second.submitCode(secondCode));

        firstLogin.join().assertLoggedIn();
        secondLogin.join().assertLoggedIn();
        assertThat(realm.usersByEmail(email)).hasSize(1);
        assertThat(realm.events("REGISTER")).hasSize(1);
    }

    // ---- realm ------------------------------------------------------------

    @Test
    void realmAllowingDuplicateEmails_isRefused() {
        EmailCodeRealm realm = EmailCodeRealm.create("duplicates", settings());
        realm.update(Map.of("loginWithEmailAllowed", false, "duplicateEmailsAllowed", true));

        Browser browser = Browser.open(realm);

        browser.assertNotLoggedIn();
        assertThat(browser.statusCode()).isEqualTo(400);
        assertThat(browser.hasForm(Browser.EMAIL_FORM)).isFalse();
        assertThat(browser.body()).contains("Email sign-in is not available");
    }

    @Test
    void realmWithoutTheAuthenticator_keepsTheStockLogin() {
        EmailCodeRealm realm = EmailCodeRealm.createUnconfigured("untouched");
        String email = realm.email("ann");
        realm.createUser(email, true, PASSWORD);

        Browser browser = Browser.open(realm);
        assertThat(browser.hasForm(Browser.EMAIL_FORM)).isFalse();
        browser.submit(Browser.PASSWORD_FORM, Map.of("username", email, "password", PASSWORD)).assertLoggedIn();
        mailbox.assertStaysAt(email, 0);
    }

    // ---- helpers ----------------------------------------------------------

    private static String differentFrom(String code) {
        char last = code.charAt(code.length() - 1);
        return code.substring(0, code.length() - 1) + (last == '9' ? '0' : (char) (last + 1));
    }
}
