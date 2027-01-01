package io.mcpwarp.keycloak.emailcode;

import org.keycloak.executors.ExecutorsProvider;
import org.keycloak.models.KeycloakSession;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.Semaphore;

/**
 * Work that must not hold up a login, on one of Keycloak's own executors. Those run four threads
 * and queue without limit, so this refuses new work once too much is pending.
 *
 * <p>Keycloak owns the threads: it shuts the executor down when the server stops or dev mode
 * reloads. Queued work may still run then, new work is refused.
 */
final class BackgroundWork {

    private final String executorName;
    private final Semaphore free;

    BackgroundWork(String executorName, int maxPending) {
        this.executorName = executorName;
        this.free = new Semaphore(maxPending);
    }

    ExecutorService executor(KeycloakSession session) {
        return session.getProvider(ExecutorsProvider.class).getExecutor(executorName);
    }

    /** @return {@code false} when the work was refused and will not run */
    boolean offer(ExecutorService executor, Runnable work) {
        if (!free.tryAcquire()) {
            return false;
        }
        try {
            executor.execute(() -> {
                try {
                    work.run();
                } finally {
                    free.release();
                }
            });
            return true;
        } catch (RejectedExecutionException e) {
            free.release();
            return false;
        }
    }
}
