package io.mcpwarp.keycloak.emailcode;

import com.herdo.keycloak.RememberMeAuthenticatorFactory;
import org.junit.jupiter.api.Test;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.provider.ProviderConfigProperty;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/** Unit tests for {@link EmailCodeAuthenticatorFactory} and the resources shipped with it. */
class EmailCodeAuthenticatorFactoryTest {

    private static final List<String> TEMPLATES = List.of(
            "email-code-email.ftl", "email-code-code.ftl", "html/email-code.ftl", "text/email-code.ftl");

    private final EmailCodeAuthenticatorFactory factory = new EmailCodeAuthenticatorFactory();

    @Test
    void servicesFile_registersBothAuthenticators() throws IOException {
        List<String> registered = new ArrayList<>();
        for (URL file : Collections.list(getClass().getClassLoader()
                .getResources("META-INF/services/" + AuthenticatorFactory.class.getName()))) {
            try (InputStream in = file.openStream()) {
                registered.addAll(new String(in.readAllBytes(), StandardCharsets.UTF_8).lines().toList());
            }
        }
        assertThat(registered).contains(
                EmailCodeAuthenticatorFactory.class.getName(), RememberMeAuthenticatorFactory.class.getName());
    }

    /** {@code null}, password, otp and recovery codes would all feed Keycloak's brute-force counters. */
    @Test
    void referenceCategory_isOurOwn() {
        assertThat(factory.getReferenceCategory()).isEqualTo("email-code");
    }

    @Test
    void configProperties_defaultsMatchTheSettingsDefaults() {
        Map<String, String> config = new HashMap<>();
        for (ProviderConfigProperty property : factory.getConfigProperties()) {
            if (property.getDefaultValue() != null) {
                config.put(property.getName(), property.getDefaultValue().toString());
            }
        }
        AuthenticatorConfigModel model = new AuthenticatorConfigModel();
        model.setConfig(config);
        assertThat(EmailCodeSettings.from(model)).isEqualTo(EmailCodeSettings.from(null));
    }

    @Test
    void messages_coverTemplatesAndSelectionScreen() {
        Properties messages = new Properties();
        try (InputStream in = resource("messages/messages_en.properties")) {
            messages.load(in);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }

        Pattern key = Pattern.compile("\"(emailCode[A-Z]\\w*)\"");
        Stream<String> used = TEMPLATES.stream().flatMap(template ->
                key.matcher(read("templates/" + template)).results().map(match -> match.group(1)));

        assertThat(messages.stringPropertyNames()).containsAll(used.toList())
                .contains("email-code-authenticator-display-name", "email-code-authenticator-help-text", "emailCodeSubject");
        assertThat(messages.values()).as("MessageFormat swallows single apostrophes")
                .noneMatch(text -> text.toString().contains("'"));
    }

    private static String read(String path) {
        try (InputStream in = resource(path)) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static InputStream resource(String path) {
        InputStream in = EmailCodeAuthenticatorFactoryTest.class.getResourceAsStream("/theme-resources/" + path);
        assertThat(in).as(path).isNotNull();
        return in;
    }
}
