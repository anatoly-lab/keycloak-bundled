package io.mcpwarp.keycloak.emailcode;

import org.keycloak.common.util.Time;
import org.keycloak.sessions.AuthenticationSessionModel;

/**
 * Where one login stands, kept in an auth note of the authentication session and namespaced by
 * execution so two email-code executions in one flow do not share a code. Keycloak drops the
 * note when the login is restarted.
 *
 * <p>Requests of the same login, such as a double submit, see each other's notes change while
 * they run. So the note is read once, when this object is created, and everything is in one note,
 * or a request could see the email of one code and the hash of another.
 */
final class LoginState {

    enum Stage { EMAIL, CODE, PASSWORD }

    /**
     * The current code, without the code itself.
     *
     * @param usable {@code false} when no mail was sent because the email may not log in
     */
    record PendingCode(String id, String hash, int digits, long expiresAt, boolean usable) {

        boolean isExpired() {
            return Time.currentTime() >= expiresAt;
        }
    }

    private record Position(Stage stage, String email, PendingCode code) {
    }

    private static final Position START = new Position(Stage.EMAIL, null, null);

    private final AuthenticationSessionModel session;
    private final String note;
    private Position position;

    LoginState(AuthenticationSessionModel session, String executionId) {
        this.session = session;
        this.note = "email-code." + executionId;
        this.position = parse(session.getAuthNote(note));
    }

    Stage stage() {
        return position.stage();
    }

    /** {@code null} only at {@link Stage#EMAIL}. */
    String email() {
        return position.email();
    }

    /** {@code null} except at {@link Stage#CODE}. */
    PendingCode code() {
        return position.code();
    }

    void waitForCode(String email, PendingCode code) {
        session.setAuthNote(note, String.join(" ", Stage.CODE.name(), code.id(), code.hash(),
                Integer.toString(code.digits()), Long.toString(code.expiresAt()), Boolean.toString(code.usable()), email));
        position = new Position(Stage.CODE, email, code);
    }

    void waitForPassword(String email) {
        session.setAuthNote(note, Stage.PASSWORD.name() + " " + email);
        position = new Position(Stage.PASSWORD, email, null);
    }

    void clear() {
        session.removeAuthNote(note);
        position = START;
    }

    /** The email comes last because it is the only part that could contain a space. */
    private static Position parse(String value) {
        if (value == null) {
            return START;
        }
        String[] stageAndRest = value.split(" ", 2);
        if (Stage.valueOf(stageAndRest[0]) == Stage.PASSWORD) {
            return new Position(Stage.PASSWORD, stageAndRest[1], null);
        }
        String[] parts = stageAndRest[1].split(" ", 6);
        PendingCode code = new PendingCode(parts[0], parts[1],
                Integer.parseInt(parts[2]), Long.parseLong(parts[3]), Boolean.parseBoolean(parts[4]));
        return new Position(Stage.CODE, parts[5], code);
    }
}
