package io.mcpwarp.keycloak.emailcode;

/**
 * A correct code that still may not log in. The reason is a Keycloak event error for the event
 * log; the visitor only ever sees one generic message.
 */
class LoginRefusedException extends RuntimeException {

    private final String eventError;

    LoginRefusedException(String eventError, String message) {
        super(message);
        this.eventError = eventError;
    }

    String eventError() {
        return eventError;
    }
}
