package io.mcpwarp.keycloak.emailcode.it;

import org.awaitility.Awaitility;

import java.time.Duration;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static io.restassured.RestAssured.given;
import static org.assertj.core.api.Assertions.assertThat;

/** Reads delivered mail back through Mailpit's REST API. */
final class Mailbox {

    private static final Pattern CODE = Pattern.compile("(?m)^.*: (\\d{6,10})\\s*$");

    private final String baseUrl;

    Mailbox(String baseUrl) {
        this.baseUrl = baseUrl;
    }

    /** Waits for the {@code count}-th mail to the address and returns the code in the newest one. */
    String code(String email, int count) {
        Awaitility.await().atMost(Duration.ofSeconds(15)).until(() -> ids(email).size() >= count);
        List<String> ids = ids(email);
        assertThat(ids).as("mails to %s", email).hasSize(count);
        Matcher code = CODE.matcher(text(ids.get(0)));
        assertThat(code.find()).as("the mail must contain a code").isTrue();
        return code.group(1);
    }

    String text(String messageId) {
        return given().get(baseUrl + "/api/v1/message/" + messageId).then().statusCode(200).extract().path("Text");
    }

    /** Delivery is asynchronous, so watch for a while instead of looking once. */
    void assertStaysAt(String email, int count) {
        Awaitility.await().during(Duration.ofSeconds(3)).atMost(Duration.ofSeconds(6))
                .until(() -> ids(email).size() == count);
    }

    /** Newest first. */
    List<String> ids(String email) {
        return given().queryParam("query", "to:" + email).get(baseUrl + "/api/v1/search")
                .then().statusCode(200).extract().jsonPath().getList("messages.ID");
    }
}
