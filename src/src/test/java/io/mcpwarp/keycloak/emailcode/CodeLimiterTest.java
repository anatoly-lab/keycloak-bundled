package io.mcpwarp.keycloak.emailcode;

import io.mcpwarp.keycloak.emailcode.CodeLimiter.Guess;
import io.mcpwarp.keycloak.emailcode.CodeLimiter.GuessStatus;
import io.mcpwarp.keycloak.emailcode.CodeLimiter.SendStatus;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SingleUseObjectProvider;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.lenient;

/**
 * Unit tests for {@link CodeLimiter} on top of an atomic in-memory store whose clock only moves
 * when a test changes {@link #now}.
 */
@ExtendWith(MockitoExtension.class)
class CodeLimiterTest {

    private static final int FAILURES_PER_DAY = 4;
    private static final int FAILURES_BEFORE_LONG_CODES = 6;
    private static final EmailCodeSettings SETTINGS =
            new EmailCodeSettings(false, 6, 300, 3, 3, FAILURES_PER_DAY, FAILURES_BEFORE_LONG_CODES, 60, "");

    @Mock
    private SingleUseObjectProvider store;
    @Mock
    private RealmModel realm;
    @Mock
    private RealmModel otherRealm;

    /** Expiry time in seconds by key. */
    private final Map<String, Long> claimed = new ConcurrentHashMap<>();
    private volatile long now;

    @BeforeEach
    void setUp() {
        lenient().when(realm.getId()).thenReturn("realm-1");
        lenient().when(otherRealm.getId()).thenReturn("realm-2");
        lenient().when(store.putIfAbsent(anyString(), anyLong()))
                .thenAnswer(call -> putIfAbsent(call.getArgument(0), call.getArgument(1)));
        lenient().when(store.contains(anyString()))
                .thenAnswer(call -> claimed.getOrDefault(call.<String>getArgument(0), 0L) > now);
        lenient().when(store.remove(anyString()))
                .thenAnswer(call -> claimed.remove(call.<String>getArgument(0)) == null ? null : Map.of());
    }

    private boolean putIfAbsent(String key, long lifespanSeconds) {
        AtomicBoolean added = new AtomicBoolean();
        claimed.compute(key, (k, expiry) -> {
            if (expiry != null && expiry > now) {
                return expiry;
            }
            added.set(true);
            return now + lifespanSeconds;
        });
        return added.get();
    }

    private CodeLimiter limiter(RealmModel realm, String email) {
        return new CodeLimiter(store, realm, email, SETTINGS);
    }

    private CodeLimiter limiter() {
        return limiter(realm, "ann@example.com");
    }

    /** A guess at a fresh six-digit code, so only the limits of the email can refuse it. */
    private GuessStatus guessNewCode(int codeNumber) {
        return limiter().claimGuess("code-" + codeNumber, 6).status();
    }

    private void fail(int times) {
        for (int i = 0; i < times; i++) {
            assertThat(guessNewCode(i)).isEqualTo(GuessStatus.ALLOWED);
        }
    }

    private void enterRightCode(String codeId, int digits) {
        Guess guess = limiter().claimGuess(codeId, digits);
        assertThat(guess.status()).isEqualTo(GuessStatus.ALLOWED);
        limiter().release(guess);
        assertThat(limiter().consume(codeId)).isTrue();
    }

    /** The daily and the long-term failure slots that are taken now, with their expiry times. */
    private Map<String, Long> failures() {
        return claimed.entrySet().stream()
                .filter(slot -> slot.getKey().contains(":fail") && slot.getValue() > now)
                .collect(Collectors.toMap(Map.Entry::getKey, Map.Entry::getValue));
    }

    private void passResendWait() {
        now += SETTINGS.resendWaitSeconds();
    }

    private void reachLongCodes() {
        fail(FAILURES_PER_DAY);
        now += CodeLimiter.DAY_SECONDS;
        fail(FAILURES_BEFORE_LONG_CODES - FAILURES_PER_DAY);
    }

    // ---- sends ------------------------------------------------------------

    @Test
    void claimSend_withinTheResendWait_isRefused() {
        assertThat(limiter().claimSend()).isEqualTo(SendStatus.ALLOWED);
        assertThat(limiter().claimSend()).isEqualTo(SendStatus.WAIT);
        assertThat(claimed.values()).containsExactlyInAnyOrder(60L, (long) CodeLimiter.DAY_SECONDS);
    }

    @Test
    void claimSend_beyondTheDailyQuota_isRefused_andStoresNothing() {
        for (int i = 0; i < SETTINGS.codesPerDay(); i++) {
            assertThat(limiter().claimSend()).isEqualTo(SendStatus.ALLOWED);
            passResendWait();
        }
        Map<String, Long> before = Map.copyOf(claimed);

        assertThat(limiter().claimSend()).isEqualTo(SendStatus.DAILY_LIMIT);
        assertThat(claimed).isEqualTo(before);
    }

    @Test
    void claimSend_parallelRequestsForOneEmail_sendOnce() {
        long allowed = IntStream.range(0, 200).parallel()
                .filter(i -> limiter().claimSend() == SendStatus.ALLOWED).count();
        assertThat(allowed).isEqualTo(1);
    }

    @Test
    void claimSend_isPerRealmAndEmail() {
        limiter().claimSend();
        assertThat(limiter(otherRealm, "ann@example.com").claimSend()).isEqualTo(SendStatus.ALLOWED);
        assertThat(limiter(realm, "bob@example.com").claimSend()).isEqualTo(SendStatus.ALLOWED);
    }

    // ---- guesses ----------------------------------------------------------

    @Test
    void claimGuess_beyondTheTriesOfACode_isRefused_andCostsNoFailure() {
        for (int i = 0; i < SETTINGS.maxTries(); i++) {
            assertThat(limiter().claimGuess("code-1", 6).status()).isEqualTo(GuessStatus.ALLOWED);
        }
        int before = claimed.size();

        assertThat(limiter().claimGuess("code-1", 6).status()).isEqualTo(GuessStatus.CODE_SPENT);
        assertThat(claimed).hasSize(before);
        assertThat(limiter().claimGuess("code-2", 6).status()).as("another code has its own tries").isEqualTo(GuessStatus.ALLOWED);
    }

    @Test
    void failures_addUpAcrossCodes_andStopSendsAndGuessesForADay() {
        fail(FAILURES_PER_DAY);

        assertThat(guessNewCode(99)).isEqualTo(GuessStatus.DAILY_LIMIT);
        assertThat(limiter().claimGuess("long-code", 10).status()).isEqualTo(GuessStatus.DAILY_LIMIT);
        assertThat(limiter().claimSend()).isEqualTo(SendStatus.DAILY_LIMIT);
        assertThat(limiter(realm, "bob@example.com").claimSend()).isEqualTo(SendStatus.ALLOWED);

        now = CodeLimiter.DAY_SECONDS - 1;
        assertThat(guessNewCode(99)).isEqualTo(GuessStatus.DAILY_LIMIT);
        now = CodeLimiter.DAY_SECONDS;
        assertThat(limiter().claimSend()).isEqualTo(SendStatus.ALLOWED);
        assertThat(guessNewCode(99)).isEqualTo(GuessStatus.ALLOWED);
    }

    @Test
    void claimGuess_parallelGuessesAtOneCode_neverExceedItsTries() {
        long allowed = IntStream.range(0, 200).parallel()
                .filter(i -> limiter().claimGuess("code-1", 6).status() == GuessStatus.ALLOWED).count();
        assertThat(allowed).isEqualTo(SETTINGS.maxTries());
    }

    @Test
    void claimGuess_parallelGuessesAtManyCodes_neverExceedTheDailyLimit() {
        long allowed = IntStream.range(0, 200).parallel()
                .filter(i -> guessNewCode(i) == GuessStatus.ALLOWED).count();
        assertThat(allowed).isEqualTo(FAILURES_PER_DAY);
    }

    // ---- longer codes -----------------------------------------------------

    @Test
    void codeDigits_growAtTheLongTermLimit_untilTheSlotsExpire() {
        assertThat(limiter().codeDigits()).isEqualTo(6);
        reachLongCodes();
        assertThat(limiter().codeDigits()).isEqualTo(10);

        now = (long) CodeLimiter.LONG_TERM_DAYS * CodeLimiter.DAY_SECONDS - 1;
        assertThat(limiter().codeDigits()).isEqualTo(10);
        now++;
        assertThat(limiter().codeDigits()).isEqualTo(6);
    }

    @Test
    void claimGuess_shortCodePastTheLongTermLimit_isRefused_butALongOneIsNot() {
        limiter().claimGuess("issued-before", 6);
        now += CodeLimiter.DAY_SECONDS;
        fail(FAILURES_PER_DAY);
        now += CodeLimiter.DAY_SECONDS;
        fail(FAILURES_BEFORE_LONG_CODES - FAILURES_PER_DAY - 1);

        assertThat(limiter().claimGuess("issued-before", 6).status()).isEqualTo(GuessStatus.CODE_SPENT);
        assertThat(limiter().claimGuess("long-code", 10).status()).isEqualTo(GuessStatus.ALLOWED);
    }

    @Test
    void claimGuess_parallelGuessesAtShortCodes_neverExceedTheLongTermLimit() {
        var manyADay = new EmailCodeSettings(false, 6, 300, 3, 3, 100, FAILURES_BEFORE_LONG_CODES, 60, "");
        long allowed = IntStream.range(0, 200).parallel()
                .filter(i -> new CodeLimiter(store, realm, "ann@example.com", manyADay)
                        .claimGuess("code-" + i, 6).status() == GuessStatus.ALLOWED).count();
        assertThat(allowed).isEqualTo(FAILURES_BEFORE_LONG_CODES);
    }

    // ---- success ----------------------------------------------------------

    @Test
    void rightCodeOnTheLastGuess_costsNothing_butEarlierGuessesStillCount() {
        fail(FAILURES_PER_DAY - 1);
        Map<String, Long> before = failures();

        Guess last = limiter().claimGuess("right", 6);
        assertThat(last.status()).isEqualTo(GuessStatus.ALLOWED);
        assertThat(guessNewCode(99)).as("held until the code is compared").isEqualTo(GuessStatus.DAILY_LIMIT);
        limiter().release(last);
        assertThat(limiter().consume("right")).isTrue();

        assertThat(failures()).isEqualTo(before);
        assertThat(guessNewCode(99)).isEqualTo(GuessStatus.ALLOWED);
        assertThat(guessNewCode(98)).isEqualTo(GuessStatus.DAILY_LIMIT);
    }

    @Test
    void rightLongCode_keepsTheCodesLong_untilTheSlotsExpire() {
        reachLongCodes();
        Map<String, Long> before = failures();

        enterRightCode("long-code", 10);

        assertThat(failures()).isEqualTo(before);
        now = (long) CodeLimiter.LONG_TERM_DAYS * CodeLimiter.DAY_SECONDS - 1;
        assertThat(limiter().codeDigits()).isEqualTo(10);
        enterRightCode("last-long-code", 10);
        assertThat(limiter().codeDigits()).isEqualTo(10);
        now++;
        assertThat(limiter().codeDigits()).isEqualTo(6);
    }

    @Test
    void release_inADoubleSubmit_leavesAWrongGuessMadeMeanwhile() {
        for (int round = 0; round < 50; round++) {
            claimed.clear();
            fail(1);
            IntStream.range(0, 3).parallel().forEach(i -> {
                if (i == 0) {
                    assertThat(guessNewCode(99)).isEqualTo(GuessStatus.ALLOWED);
                } else {
                    Guess right = limiter().claimGuess("right", 6);
                    assertThat(right.status()).isEqualTo(GuessStatus.ALLOWED);
                    limiter().release(right);
                }
            });
            assertThat(failures().keySet()).filteredOn(key -> key.contains(":fail:")).hasSize(2);
            assertThat(failures().keySet()).filteredOn(key -> key.contains(":fail30:")).hasSize(2);
        }
    }

    @Test
    void consume_parallelCalls_succeedOnce() {
        long consumed = IntStream.range(0, 50).parallel().filter(i -> limiter().consume("code-1")).count();
        assertThat(consumed).isEqualTo(1);
    }

    @Test
    void isUsed_onlyOnceTheCodeIsConsumed() {
        assertThat(limiter().isUsed("code-1")).isFalse();
        limiter().consume("code-1");
        assertThat(limiter().isUsed("code-1")).isTrue();
        assertThat(limiter().isUsed("code-2")).isFalse();
    }

    // ---- store ------------------------------------------------------------

    @Test
    void storeFailure_countsAsLimitReached() {
        lenient().when(store.putIfAbsent(anyString(), anyLong())).thenThrow(new IllegalStateException("store down"));
        lenient().when(store.contains(anyString())).thenThrow(new IllegalStateException("store down"));
        lenient().when(store.remove(anyString())).thenThrow(new IllegalStateException("store down"));

        assertThat(limiter().claimSend()).isNotEqualTo(SendStatus.ALLOWED);
        assertThat(guessNewCode(1)).isNotEqualTo(GuessStatus.ALLOWED);
        assertThat(limiter().consume("code-1")).isFalse();
        assertThat(limiter().codeDigits()).isEqualTo(10);
        assertThatCode(() -> limiter().release(new Guess(GuessStatus.ALLOWED, List.of("key")))).doesNotThrowAnyException();
    }

    @Test
    void keys_doNotContainTheEmail() {
        limiter().claimSend();
        fail(1);
        assertThat(claimed.keySet()).noneMatch(key -> key.contains("ann"));
    }
}
