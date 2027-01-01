package io.mcpwarp.keycloak.emailcode.it;

import io.restassured.http.ContentType;
import io.restassured.http.Cookie;
import io.restassured.response.Response;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static io.restassured.RestAssured.given;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * One browser: its own cookie jar and the page it is currently looking at. Forms are found by
 * id with a regex for the same reason as in {@code RememberMeAuthenticatorIT}.
 */
final class Browser {

    static final String EMAIL_FORM = "kc-email-code-email-form";
    static final String CODE_FORM = "kc-email-code-code-form";
    static final String RESEND_FORM = "kc-email-code-resend-form";
    static final String CHANGE_FORM = "kc-email-code-change-form";
    static final String PASSWORD_FORM = "kc-form-login";
    static final String OTP_FORM = "kc-otp-login-form";
    private static final String RESET_FORM = "kc-reset-password-form";
    private static final Pattern CONSENT_ACTION = Pattern.compile("action=\"([^\"]+/login-actions/consent[^\"]*)\"");
    private static final Pattern CONSENT_CODE = Pattern.compile("name=\"session_code\"\\s+value=\"([^\"]+)\"");

    private final EmailCodeRealm realm;
    private final Map<String, String> cookies = new HashMap<>();
    private Response page;

    private Browser(EmailCodeRealm realm) {
        this.realm = realm;
    }

    static Browser open(EmailCodeRealm realm) {
        Browser browser = new Browser(realm);
        browser.openLogin();
        return browser;
    }

    /** Starts a login at the client; repeating it in the same browser restarts the login. */
    Browser openLogin() {
        return openLogin(Map.of());
    }

    /** @param parameters added to the authorization request, such as {@code prompt} */
    Browser openLogin(Map<String, String> parameters) {
        return show(given()
                .redirects().follow(false)
                .cookies(cookies)
                .queryParams(parameters)
                .queryParam("client_id", EmailCodeRealm.CLIENT)
                .queryParam("response_type", "code")
                .queryParam("redirect_uri", EmailCodeRealm.REDIRECT_URI)
                .queryParam("scope", "openid")
                .queryParam("state", "test-state")
                .get("/realms/" + realm.name() + "/protocol/openid-connect/auth"));
    }

    Browser submitEmail(String email) {
        return submit(EMAIL_FORM, Map.of("email", email));
    }

    Browser submitCode(String code) {
        return submit(CODE_FORM, Map.of("code", code));
    }

    Browser submitPassword(String password) {
        return submit(PASSWORD_FORM, Map.of("password", password));
    }

    Browser resend() {
        return submit(RESEND_FORM, Map.of("resend", "true"));
    }

    /** Posts any fields to a form of the current page, including ones the form does not have. */
    Browser submit(String formId, Map<String, String> fields) {
        return show(post(formAction(formId), fields));
    }

    /** Posts to any URL without changing the current page or the cookies, so it can run in parallel. */
    Response post(String url, Map<String, String> fields) {
        return given()
                .redirects().follow(false)
                .cookies(cookies)
                .contentType(ContentType.URLENC)
                .formParams(fields)
                .post(url);
    }

    /** The same submission eight times at once. */
    List<Response> postInParallel(String url, Map<String, String> fields) {
        try (ExecutorService threads = Executors.newFixedThreadPool(8)) {
            List<CompletableFuture<Response>> requests = Stream
                    .generate(() -> CompletableFuture.supplyAsync(() -> post(url, fields), threads))
                    .limit(8).toList();
            return requests.stream().map(CompletableFuture::join).toList();
        }
    }

    /** Requests a password reset for the account in this login's tab, then returns to the login. */
    Browser visitResetCredentials(String username) {
        String tabId = tabId();
        openLoginAction("reset-credentials", tabId);
        submit(RESET_FORM, Map.of("username", username));
        return openLoginAction("authenticate", tabId);
    }

    /** Opens the login of the given tab again, the way the back button or a bookmark would. */
    Browser openLoginAction(String action, String tabId) {
        show(given()
                .redirects().follow(false)
                .cookies(cookies)
                .queryParam("client_id", EmailCodeRealm.CLIENT)
                .queryParam("tab_id", tabId)
                .get("/realms/" + realm.name() + "/login-actions/" + action));
        return followRedirects();
    }

    /** Follows redirects inside Keycloak and stops at the client's. */
    Browser followRedirects() {
        for (int i = 0; i < 5 && page.statusCode() == 302 && !page.getHeader("Location").startsWith(EmailCodeRealm.REDIRECT_URI); i++) {
            show(given()
                    .redirects().follow(false)
                    .urlEncodingEnabled(false)
                    .cookies(cookies)
                    .get(withoutHost(page.getHeader("Location"))));
        }
        return this;
    }

    /** The consent form has no id, so it is found by its address. */
    Browser acceptConsent() {
        assertOnConsentScreen();
        Matcher action = CONSENT_ACTION.matcher(body());
        Matcher code = CONSENT_CODE.matcher(body());
        assertThat(action.find() && code.find()).as("consent form in %s", body()).isTrue();
        show(post(withoutHost(action.group(1).replace("&amp;", "&")),
                Map.of("session_code", code.group(1), "accept", "Yes")));
        return followRedirects();
    }

    void assertOnConsentScreen() {
        assertThat(CONSENT_ACTION.matcher(body()).find())
                .as("consent screen expected, status %d, page: %s", statusCode(), body()).isTrue();
    }

    String tabId() {
        Matcher tab = Pattern.compile("tab_id=([^&\"]+)").matcher(body());
        assertThat(tab.find()).as("tab_id in %s", body()).isTrue();
        return tab.group(1);
    }

    /** The authorization code the finished login handed to the client. */
    String authorizationCode() {
        assertLoggedIn();
        Matcher code = Pattern.compile("[?&]code=([^&]+)").matcher(page.getHeader("Location"));
        assertThat(code.find()).isTrue();
        return code.group(1);
    }

    boolean hasForm(String formId) {
        return formMatcher(formId).find();
    }

    String body() {
        return page.getBody().asString();
    }

    /** The page without the values that differ between any two requests. */
    String comparableBody(String email) {
        return body()
                .replace(email, "EMAIL")
                .replaceAll("session_code=[^&\"]*", "session_code=X")
                .replaceAll("tab_id=[^&\"]*", "tab_id=X")
                .replaceAll("client_data=[^&\"]*", "client_data=X")
                .replaceAll("(?s)checkAuthSession\\(.*?\\);", "checkAuthSession(X);");
    }

    int statusCode() {
        return page.statusCode();
    }

    void assertOnCodeScreen() {
        assertThat(hasForm(CODE_FORM)).as("code screen expected, status %d, page: %s", statusCode(), body()).isTrue();
    }

    void assertOnEmailScreen() {
        assertThat(hasForm(EMAIL_FORM)).as("email screen expected, status %d, page: %s", statusCode(), body()).isTrue();
    }

    void assertNotLoggedIn() {
        assertThat(isLoggedIn()).as("must not be logged in, Location: %s", page.getHeader("Location")).isFalse();
        assertThat(page.getDetailedCookies().get("KEYCLOAK_IDENTITY")).isNull();
    }

    void assertLoggedIn() {
        assertThat(isLoggedIn())
                .as("login expected, status %d, Location %s, page: %s", statusCode(), page.getHeader("Location"), body())
                .isTrue();
    }

    long identityCookieMaxAge() {
        return page.getDetailedCookies().get("KEYCLOAK_IDENTITY").getMaxAge();
    }

    private boolean isLoggedIn() {
        return isLogin(page);
    }

    /** Whether the response sends the browser back to the client with an authorization code. */
    static boolean isLogin(Response response) {
        String location = response.getHeader("Location");
        return response.statusCode() == 302 && location != null
                && location.startsWith(EmailCodeRealm.REDIRECT_URI) && location.contains("code=");
    }

    private Browser show(Response response) {
        for (Cookie cookie : response.getDetailedCookies()) {
            if (cookie.getMaxAge() == 0) {
                cookies.remove(cookie.getName());
            } else {
                cookies.put(cookie.getName(), cookie.getValue());
            }
        }
        page = response;
        return this;
    }

    String formAction(String formId) {
        Matcher form = formMatcher(formId);
        assertThat(form.find()).as("form %s expected, status %d, page: %s", formId, statusCode(), body()).isTrue();
        return withoutHost(form.group(1).replace("&amp;", "&"));
    }

    /** Keycloak writes some addresses in full and some, like the consent form's, without the host. */
    private static String withoutHost(String url) {
        return url.startsWith("/") ? url : url.substring(url.indexOf('/', url.indexOf("://") + 3));
    }

    private Matcher formMatcher(String formId) {
        return Pattern.compile("<form\\b[^>]*\\bid=\"" + formId + "\"[^>]*\\baction=\"([^\"]+)\"").matcher(body());
    }
}
