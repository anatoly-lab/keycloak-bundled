package io.mcpwarp.keycloak.emailcode;

import org.keycloak.email.EmailException;
import org.keycloak.email.freemarker.FreeMarkerEmailTemplateProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.light.LightweightUserAdapter;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Renders the code mail with Keycloak's own email theme machinery, without sending it.
 *
 * <p>Keycloak's templates need a user, but the email may not belong to one. Every mail is
 * rendered for an in-memory stand-in that only has the email, so known and unknown emails cost
 * the same and nothing stored on an account ends up in a mail before the code is verified.
 */
final class CodeMailRenderer extends FreeMarkerEmailTemplateProvider {

    private static final String SUBJECT_KEY = "emailCodeSubject";
    private static final String TEMPLATE = "email-code.ftl";

    /** A finished mail. Its {@code toString} hides the bodies, which contain the code. */
    record CodeMail(String address, String subject, String text, String html) {

        @Override
        public String toString() {
            return "CodeMail[subject=" + subject + "]";
        }
    }

    CodeMailRenderer(KeycloakSession session, RealmModel realm) {
        super(session);
        setRealm(realm);
    }

    CodeMail render(String email, String code, int lifetimeSeconds) throws EmailException {
        LightweightUserAdapter recipient = new LightweightUserAdapter(session, realm, null);
        recipient.setUsername(email);
        recipient.setEmail(email);
        setUser(recipient);

        Map<String, Object> attributes = new HashMap<>();
        attributes.put("code", code);
        attributes.put("expiresInMinutes", Math.ceilDiv(lifetimeSeconds, 60));
        EmailTemplate mail = processTemplate(SUBJECT_KEY, List.of(), TEMPLATE, attributes);
        return new CodeMail(email, mail.getSubject(), mail.getTextBody(), mail.getHtmlBody());
    }
}
