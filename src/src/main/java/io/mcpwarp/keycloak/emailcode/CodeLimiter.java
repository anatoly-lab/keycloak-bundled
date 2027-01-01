package io.mcpwarp.keycloak.emailcode;

import org.jboss.logging.Logger;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SingleUseObjectProvider;

import java.util.List;
import java.util.Optional;
import java.util.function.Supplier;
import java.util.stream.IntStream;
import java.util.stream.Stream;

/**
 * Send quota, resend wait, guess limits and single use for one email in one realm.
 *
 * <p>Every limit is a set of slots in Keycloak's cluster-wide single-use store, each claimed
 * with an atomic {@code putIfAbsent}, so parallel requests on any node cannot exceed it and
 * restarting the login does not reset it. A slot expires on its own, which makes each quota a
 * sliding window. A store error counts as "limit reached". The store cannot update an entry
 * atomically, so one entry with a counter in it would not do.
 *
 * <p>Wrong guesses are counted per code, per day and over {@value #LONG_TERM_DAYS} days. The last
 * two belong to the email. Neither a new code nor a login resets them, they only expire. When the
 * long-term slots are used up, only codes of {@value #LONG_CODE_DIGITS} digits are sent and
 * accepted.
 *
 * <p>Nothing here depends on whether the email has an account, or the limits would reveal it.
 *
 * <p>The slot scheme is adapted from {@code IssuanceLimiter} in
 * <a href="https://github.com/for-keycloak/email-otp-authenticator">for-keycloak/email-otp-authenticator</a>
 * (Unlicense).
 */
final class CodeLimiter {

    static final int DAY_SECONDS = 86_400;
    static final int LONG_TERM_DAYS = 30;
    static final int LONG_CODE_DIGITS = 10;

    private static final Logger LOG = Logger.getLogger(CodeLimiter.class);

    private final SingleUseObjectProvider store;
    private final String prefix;
    private final EmailCodeSettings settings;
    private final Slots sends;
    private final Slots dailyFailures;
    private final Slots longTermFailures;

    CodeLimiter(SingleUseObjectProvider store, RealmModel realm, String email, EmailCodeSettings settings) {
        this.store = store;
        this.prefix = "email-code:" + Codes.sha256(realm.getId() + '\n' + email) + ":";
        this.settings = settings;
        this.sends = new Slots("day:", settings.codesPerDay(), DAY_SECONDS);
        this.dailyFailures = new Slots("fail:", settings.failuresPerDay(), DAY_SECONDS);
        this.longTermFailures = new Slots("fail30:", settings.failuresBeforeLongCodes(), (long) LONG_TERM_DAYS * DAY_SECONDS);
    }

    enum SendStatus { ALLOWED, WAIT, DAILY_LIMIT }

    enum GuessStatus { ALLOWED, CODE_SPENT, DAILY_LIMIT }

    /** @param failureKeys the failure slots this guess holds, for {@link #release} */
    record Guess(GuessStatus status, List<String> failureKeys) {

        private static Guess refused(GuessStatus status) {
            return new Guess(status, List.of());
        }
    }

    SendStatus claimSend() {
        return failClosed(SendStatus.DAILY_LIMIT, () -> {
            if (sends.allClaimed() || dailyFailures.allClaimed()) {
                return SendStatus.DAILY_LIMIT;
            }
            if (!store.putIfAbsent(prefix + "wait", settings.resendWaitSeconds())) {
                return SendStatus.WAIT;
            }
            return sends.claim().isPresent() ? SendStatus.ALLOWED : SendStatus.DAILY_LIMIT;
        });
    }

    /** Digits for the next code. */
    int codeDigits() {
        return failClosed(LONG_CODE_DIGITS, () ->
                longTermFailures.allClaimed() ? LONG_CODE_DIGITS : settings.codeLength());
    }

    /**
     * Must be called before the code is compared, so racing guesses are capped too. Every guess
     * counts as a failure unless {@link #release} takes it back.
     *
     * <p>The looks before the claims only keep a guess that is refused anyway from using up slots.
     */
    Guess claimGuess(String codeId, int codeDigits) {
        return failClosed(Guess.refused(GuessStatus.CODE_SPENT), () -> {
            boolean shortCode = codeDigits < LONG_CODE_DIGITS;
            if (dailyFailures.allClaimed()) {
                return Guess.refused(GuessStatus.DAILY_LIMIT);
            }
            if (shortCode && longTermFailures.allClaimed()) {
                return Guess.refused(GuessStatus.CODE_SPENT);
            }
            if (new Slots("try:" + codeId + ":", settings.maxTries(), codeKeyLifespan()).claim().isEmpty()) {
                return Guess.refused(GuessStatus.CODE_SPENT);
            }
            Optional<String> daily = dailyFailures.claim();
            if (daily.isEmpty()) {
                return Guess.refused(GuessStatus.DAILY_LIMIT);
            }
            Optional<String> longTerm = longTermFailures.claim();
            if (shortCode && longTerm.isEmpty()) {
                return Guess.refused(GuessStatus.CODE_SPENT);
            }
            return new Guess(GuessStatus.ALLOWED, Stream.concat(daily.stream(), longTerm.stream()).toList());
        });
    }

    /** Uses the code up. Only the first caller gets {@code true}. */
    boolean consume(String codeId) {
        return failClosed(false, () -> store.putIfAbsent(prefix + "used:" + codeId, codeKeyLifespan()));
    }

    /** Only for choosing what to show. Whether a code may be used is up to {@link #consume}. */
    boolean isUsed(String codeId) {
        return failClosed(true, () -> store.contains(prefix + "used:" + codeId));
    }

    /**
     * Takes back a guess that had the right code, so that it costs nothing.
     *
     * <p>Nothing else frees a slot before it expires, so the slots are still this guess's own. Call
     * it once per guess: afterwards another guess may hold them.
     */
    void release(Guess guess) {
        try {
            guess.failureKeys().forEach(store::remove);
        } catch (RuntimeException e) {
            LOG.warn("Could not take back an email code guess, it expires on its own", e);
        }
    }

    /** Outlives the code itself, so the slots cannot expire while the code is still valid. */
    private long codeKeyLifespan() {
        return settings.codeLifetimeSeconds() + 60L;
    }

    private static <T> T failClosed(T whenBroken, Supplier<T> claim) {
        try {
            return claim.get();
        } catch (RuntimeException e) {
            LOG.warn("Email code limit store failed, treating the limit as reached", e);
            return whenBroken;
        }
    }

    private final class Slots {

        private final String name;
        private final int count;
        private final long lifespanSeconds;

        Slots(String name, int count, long lifespanSeconds) {
            this.name = name;
            this.count = count;
            this.lifespanSeconds = lifespanSeconds;
        }

        Stream<String> keys() {
            return IntStream.range(0, count).mapToObj(slot -> prefix + name + slot);
        }

        boolean allClaimed() {
            return keys().allMatch(store::contains);
        }

        /** @return the key of the slot, or empty when all are taken */
        Optional<String> claim() {
            return keys().filter(key -> store.putIfAbsent(key, lifespanSeconds)).findFirst();
        }
    }
}
