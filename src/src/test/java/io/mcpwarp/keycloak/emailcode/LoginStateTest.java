package io.mcpwarp.keycloak.emailcode;

import io.mcpwarp.keycloak.emailcode.LoginState.PendingCode;
import io.mcpwarp.keycloak.emailcode.LoginState.Stage;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.HashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.lenient;

/** Unit tests for {@link LoginState}. Each instance stands for one request of the same login. */
@ExtendWith(MockitoExtension.class)
class LoginStateTest {

    private static final String EMAIL = "ann@example.com";
    private static final PendingCode CODE = new PendingCode("id-1", "hash-1", 6, 1_800_000_000L, true);

    @Mock
    private AuthenticationSessionModel session;
    private final Map<String, String> notes = new HashMap<>();

    @BeforeEach
    void setUp() {
        lenient().when(session.getAuthNote(anyString())).thenAnswer(call -> notes.get(call.<String>getArgument(0)));
        lenient().doAnswer(call -> notes.put(call.getArgument(0), call.getArgument(1)))
                .when(session).setAuthNote(anyString(), anyString());
        lenient().doAnswer(call -> notes.remove(call.<String>getArgument(0)))
                .when(session).removeAuthNote(anyString());
    }

    private LoginState request() {
        return new LoginState(session, "execution-1");
    }

    @Test
    void newLogin_startsAtTheEmail() {
        assertThat(request().stage()).isEqualTo(Stage.EMAIL);
        assertThat(request().email()).isNull();
        assertThat(request().code()).isNull();
    }

    @Test
    void waitForCode_isSeenByTheNextRequest() {
        request().waitForCode(EMAIL, CODE);

        assertThat(request().stage()).isEqualTo(Stage.CODE);
        assertThat(request().email()).isEqualTo(EMAIL);
        assertThat(request().code()).isEqualTo(CODE);
        assertThat(new LoginState(session, "execution-2").stage()).isEqualTo(Stage.EMAIL);
    }

    @Test
    void waitForPassword_replacesTheCode() {
        request().waitForCode(EMAIL, CODE);
        request().waitForPassword("bob@example.com");

        assertThat(request().stage()).isEqualTo(Stage.PASSWORD);
        assertThat(request().email()).isEqualTo("bob@example.com");
        assertThat(request().code()).isNull();
    }

    @Test
    void changesByAnotherRequest_doNotReachARunningOne() {
        request().waitForCode(EMAIL, CODE);
        LoginState running = request();

        request().clear();
        assertThat(running.stage()).isEqualTo(Stage.CODE);
        assertThat(running.email()).isEqualTo(EMAIL);
        assertThat(running.code()).isEqualTo(CODE);

        request().waitForPassword("bob@example.com");
        assertThat(running.email()).isEqualTo(EMAIL);
        assertThat(running.code()).isEqualTo(CODE);
    }

    @Test
    void ownChanges_areSeenAtOnce() {
        LoginState state = request();
        state.waitForCode(EMAIL, CODE);
        assertThat(state.code()).isEqualTo(CODE);

        state.clear();
        assertThat(state.stage()).isEqualTo(Stage.EMAIL);
        assertThat(state.email()).isNull();
        assertThat(notes).isEmpty();
    }
}
