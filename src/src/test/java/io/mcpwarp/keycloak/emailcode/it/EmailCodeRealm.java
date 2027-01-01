package io.mcpwarp.keycloak.emailcode.it;

import io.restassured.http.ContentType;
import io.restassured.response.Response;
import io.restassured.specification.RequestSpecification;
import org.awaitility.Awaitility;

import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static io.restassured.RestAssured.given;

/**
 * One throwaway realm per test, set up through the admin REST API: SMTP pointing at the mail
 * catcher, one public client, one identity provider and a browser flow of
 *
 * <pre>
 * Cookie                      ALTERNATIVE
 * email-code-forms            ALTERNATIVE
 *   Email Code Login          REQUIRED
 *   Remember Me Authenticator REQUIRED
 * </pre>
 */
final class EmailCodeRealm {

    static final String CLIENT = "app";
    static final String REDIRECT_URI = "http://localhost/callback";
    static final String IDP_ALIAS = "social";
    static final String IDP_ALIAS_LINKED = "stranger-idp";
    static final String MAIL_HOST = "mailpit";
    static final int SMTP_PORT = 1025;
    static final long REMEMBER_ME_MAX_AGE_SECONDS = 2_592_000L;

    private static final String FLOW = "email-code-browser";
    private static final String FORMS = "email-code-forms";

    private static final String SECOND_FACTOR = "email-code-second-factor";

    private final String name;
    private boolean secondFactor;

    private EmailCodeRealm(String name) {
        this.name = name;
    }

    /** A realm with the email code flow bound; {@code settings} are the authenticator's config. */
    static EmailCodeRealm create(String name, Map<String, String> settings) {
        EmailCodeRealm realm = createUnconfigured(name);
        realm.bindEmailCodeFlow(settings);
        return realm;
    }

    /** The README's layout for a second factor: a conditional OTP subflow after the code. */
    static EmailCodeRealm createWithSecondFactor(String name, Map<String, String> settings) {
        EmailCodeRealm realm = createUnconfigured(name);
        realm.secondFactor = true;
        realm.bindEmailCodeFlow(settings);
        return realm;
    }

    /** The same realm, but still on Keycloak's stock browser flow. */
    static EmailCodeRealm createUnconfigured(String name) {
        Map<String, Object> rep = new HashMap<>();
        rep.put("realm", name);
        rep.put("enabled", true);
        rep.put("rememberMe", true);
        rep.put("ssoSessionMaxLifespanRememberMe", REMEMBER_ME_MAX_AGE_SECONDS);
        rep.put("ssoSessionIdleTimeoutRememberMe", REMEMBER_ME_MAX_AGE_SECONDS);
        rep.put("registrationAllowed", false);
        rep.put("eventsEnabled", true);
        rep.put("smtpServer", smtp(SMTP_PORT));
        json().body(rep).post("/admin/realms").then().statusCode(201);

        EmailCodeRealm realm = new EmailCodeRealm(name);
        realm.post("/clients", Map.of(
                "clientId", CLIENT,
                "enabled", true,
                "publicClient", true,
                "standardFlowEnabled", true,
                "directAccessGrantsEnabled", true,
                "redirectUris", List.of(REDIRECT_URI)));
        realm.createIdentityProvider(IDP_ALIAS);
        realm.createIdentityProvider(IDP_ALIAS_LINKED);
        realm.disableVerifyProfile();
        return realm;
    }

    String name() {
        return name;
    }

    /** An address nobody else uses, so mail assertions cannot see another test's messages. */
    String email(String localPart) {
        return localPart + "@" + name + ".test";
    }

    // ---- realm settings ---------------------------------------------------

    void update(Map<String, Object> changes) {
        Map<String, Object> rep = json().get("/admin/realms/" + name).then().statusCode(200).extract().jsonPath().getMap("$");
        rep.putAll(changes);
        json().body(rep).put("/admin/realms/" + name).then().statusCode(204);
    }

    void useSmtpPort(int port) {
        update(Map.of("smtpServer", smtp(port)));
    }

    private static Map<String, String> smtp(int port) {
        return Map.of("host", MAIL_HOST, "port", Integer.toString(port), "from", "no-reply@keycloak.test");
    }

    private void createIdentityProvider(String alias) {
        post("/identity-provider/instances", Map.of(
                "alias", alias,
                "providerId", "oidc",
                "enabled", true,
                "config", Map.of(
                        "clientId", "broker",
                        "clientSecret", "secret",
                        "authorizationUrl", "http://localhost/auth",
                        "tokenUrl", "http://localhost/token")));
    }

    /** New accounts only have an email; without this the login would stop to ask for a name. */
    private void disableVerifyProfile() {
        String path = path("/authentication/required-actions/VERIFY_PROFILE");
        Map<String, Object> action = json().get(path).then().statusCode(200).extract().jsonPath().getMap("$");
        action.put("enabled", false);
        json().body(action).put(path).then().statusCode(204);
    }

    private void bindEmailCodeFlow(Map<String, String> settings) {
        post("/authentication/flows", Map.of(
                "alias", FLOW, "providerId", "basic-flow", "topLevel", true, "builtIn", false));
        post("/authentication/flows/" + FLOW + "/executions/execution", Map.of("provider", "auth-cookie"));
        post("/authentication/flows/" + FLOW + "/executions/flow", Map.of(
                "alias", FORMS, "type", "basic-flow", "provider", "registration-page-form", "description", ""));
        post("/authentication/flows/" + FORMS + "/executions/execution", Map.of("provider", "email-code-authenticator"));
        if (secondFactor) {
            post("/authentication/flows/" + FORMS + "/executions/flow", Map.of(
                    "alias", SECOND_FACTOR, "type", "basic-flow", "provider", "registration-page-form", "description", ""));
            post("/authentication/flows/" + SECOND_FACTOR + "/executions/execution", Map.of("provider", "conditional-user-configured"));
            post("/authentication/flows/" + SECOND_FACTOR + "/executions/execution", Map.of("provider", "auth-otp-form"));
        }
        post("/authentication/flows/" + FORMS + "/executions/execution", Map.of("provider", "remember-me-authenticator"));

        for (Map<String, Object> execution : executions()) {
            boolean topLevel = Integer.valueOf(0).equals(execution.get("level"));
            boolean conditional = SECOND_FACTOR.equals(execution.get("displayName"));
            execution.put("requirement", topLevel ? "ALTERNATIVE" : conditional ? "CONDITIONAL" : "REQUIRED");
            json().body(execution).put(path("/authentication/flows/" + FLOW + "/executions")).then().statusCode(204);
            if ("email-code-authenticator".equals(execution.get("providerId"))) {
                post("/authentication/executions/" + execution.get("id") + "/config",
                        Map.of("alias", "email code", "config", settings));
            }
        }
        update(Map.of("browserFlow", FLOW));
    }

    private List<Map<String, Object>> executions() {
        return json().get(path("/authentication/flows/" + FLOW + "/executions"))
                .then().statusCode(200).extract().jsonPath().getList("$");
    }

    // ---- users ------------------------------------------------------------

    void requireConsent() {
        updateClient(Map.of("consentRequired", true));
    }

    void useBackchannelLogoutUrl(String url) {
        updateClient(Map.of("attributes", Map.of("backchannel.logout.url", url)));
    }

    private void updateClient(Map<String, Object> changes) {
        Map<String, Object> client = new HashMap<>(json().queryParam("clientId", CLIENT).get(path("/clients"))
                .then().statusCode(200).extract().jsonPath().getMap("[0]"));
        client.putAll(changes);
        json().body(client).put(path("/clients/" + client.get("id"))).then().statusCode(204);
    }

    /** @param password may be {@code null} for a user without one */
    String createUser(String email, boolean emailVerified, String password) {
        return createUser(email, emailVerified, password == null ? null
                : Map.of("type", "password", "value", password, "temporary", false));
    }

    /** A verified user with an authenticator app that uses Keycloak's default TOTP settings. */
    String createUserWithOtp(String email, String secret) {
        return createUser(email, true, Map.of(
                "type", "otp",
                "secretData", "{\"value\":\"" + secret + "\"}",
                "credentialData", "{\"subType\":\"totp\",\"digits\":6,\"counter\":0,\"period\":30,\"algorithm\":\"HmacSHA1\"}"));
    }

    private String createUser(String email, boolean emailVerified, Map<String, Object> credential) {
        Map<String, Object> user = new HashMap<>();
        user.put("username", email);
        user.put("email", email);
        user.put("firstName", "Test");
        user.put("lastName", "User");
        user.put("enabled", true);
        user.put("emailVerified", emailVerified);
        if (credential != null) {
            user.put("credentials", List.of(credential));
        }
        post("/users", user);
        return userByEmail(email).get("id").toString();
    }

    List<Map<String, Object>> usersByEmail(String email) {
        return json().queryParam("email", email).queryParam("exact", true).get(path("/users"))
                .then().statusCode(200).extract().jsonPath().getList("$");
    }

    Map<String, Object> userByEmail(String email) {
        List<Map<String, Object>> users = usersByEmail(email);
        if (users.size() != 1) {
            throw new AssertionError("Expected one user with email " + email + " but found " + users);
        }
        return users.get(0);
    }

    void setEnabled(String userId, boolean enabled) {
        updateUser(userId, Map.of("enabled", enabled));
    }

    void updateUser(String userId, Map<String, Object> changes) {
        Map<String, Object> user = new HashMap<>(user(userId));
        user.putAll(changes);
        json().body(user).put(path("/users/" + userId)).then().statusCode(204);
    }

    /** All details, unlike the user search. */
    Map<String, Object> user(String userId) {
        return json().get(path("/users/" + userId)).then().statusCode(200).extract().jsonPath().getMap("$");
    }

    void linkIdentityProvider(String userId, String alias) {
        json().body(Map.of("identityProvider", alias, "userId", "external-1", "userName", "external"))
                .post(path("/users/" + userId + "/federated-identity/" + alias)).then().statusCode(204);
    }

    List<Map<String, Object>> list(String userId, String what) {
        return json().get(path("/users/" + userId + "/" + what)).then().statusCode(200).extract().jsonPath().getList("$");
    }

    List<Map<String, Object>> offlineSessions(String userId) {
        String clientUuid = json().queryParam("clientId", CLIENT).get(path("/clients"))
                .then().statusCode(200).extract().path("[0].id");
        return list(userId, "offline-sessions/" + clientUuid);
    }

    int passwordFailures(String userId) {
        return json().get(path("/attack-detection/brute-force/users/" + userId))
                .then().statusCode(200).extract().path("numFailures");
    }

    /** Failures are counted in the background, so wait for the lock instead of assuming it. */
    void awaitBruteForceLock(String userId) {
        Awaitility.await().atMost(Duration.ofSeconds(15)).until(() ->
                json().get(path("/attack-detection/brute-force/users/" + userId))
                        .then().statusCode(200).extract().<Boolean>path("disabled"));
    }

    void createRole(String role) {
        post("/roles", Map.of("name", role));
    }

    void grantRole(String userId, String role) {
        json().body(List.of(role(role))).post(path("/users/" + userId + "/role-mappings/realm")).then().statusCode(204);
    }

    void grantRoleThroughGroup(String userId, String role) {
        post("/groups", Map.of("name", "holders"));
        String groupId = json().get(path("/groups")).then().statusCode(200).extract().path("[0].id");
        json().body(List.of(role(role))).post(path("/groups/" + groupId + "/role-mappings/realm")).then().statusCode(204);
        json().put(path("/users/" + userId + "/groups/" + groupId)).then().statusCode(204);
    }

    private Map<String, Object> role(String role) {
        return json().get(path("/roles/" + role)).then().statusCode(200).extract().jsonPath().getMap("$");
    }

    // ---- tokens and events ------------------------------------------------

    /** Logs in with the password directly, the way a stranger with a pre-set password would. */
    Response passwordGrant(String username, String password, String scope) {
        return given().contentType(ContentType.URLENC)
                .formParam("grant_type", "password")
                .formParam("client_id", CLIENT)
                .formParam("username", username)
                .formParam("password", password)
                .formParam("scope", scope)
                .post("/realms/" + name + "/protocol/openid-connect/token");
    }

    /** The refresh token the client gets for a login that finished in the browser. */
    String refreshToken(Browser loggedIn) {
        return given().contentType(ContentType.URLENC)
                .formParam("grant_type", "authorization_code")
                .formParam("client_id", CLIENT)
                .formParam("code", loggedIn.authorizationCode())
                .formParam("redirect_uri", REDIRECT_URI)
                .post("/realms/" + name + "/protocol/openid-connect/token")
                .then().statusCode(200).extract().path("refresh_token");
    }

    Response refresh(String refreshToken) {
        return given().contentType(ContentType.URLENC)
                .formParam("grant_type", "refresh_token")
                .formParam("client_id", CLIENT)
                .formParam("refresh_token", refreshToken)
                .post("/realms/" + name + "/protocol/openid-connect/token");
    }

    List<Map<String, Object>> events(String type) {
        return json().queryParam("type", type).get(path("/events")).then().statusCode(200).extract().jsonPath().getList("$");
    }

    // ---- plumbing ---------------------------------------------------------

    private void post(String subPath, Object body) {
        json().body(body).post(path(subPath)).then().statusCode(201);
    }

    private String path(String subPath) {
        return "/admin/realms/" + name + subPath;
    }

    /** The admin-cli token lives 60 seconds, so every request gets a fresh one. */
    private static RequestSpecification json() {
        String token = given().contentType(ContentType.URLENC)
                .formParam("grant_type", "password")
                .formParam("client_id", "admin-cli")
                .formParam("username", Fixtures.ADMIN)
                .formParam("password", Fixtures.ADMIN)
                .post("/realms/master/protocol/openid-connect/token")
                .then().statusCode(200).extract().path("access_token");
        return given().header("Authorization", "Bearer " + token).contentType(ContentType.JSON).accept(ContentType.JSON);
    }
}
