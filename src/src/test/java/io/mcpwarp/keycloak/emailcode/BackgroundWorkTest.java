package io.mcpwarp.keycloak.emailcode;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.util.ArrayDeque;
import java.util.List;
import java.util.Queue;
import java.util.concurrent.AbstractExecutorService;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Unit tests for {@link BackgroundWork}. */
class BackgroundWorkTest {

    private final BackgroundWork work = new BackgroundWork("test", 2);
    private final QueueOnlyExecutor executor = new QueueOnlyExecutor();
    private final ExecutorService stopped = Executors.newSingleThreadExecutor();

    @AfterEach
    void stopThreads() {
        stopped.shutdownNow();
    }

    @Test
    void offer_beyondTheLimit_isRefusedUntilSomethingFinishes() {
        assertThat(work.offer(executor, () -> { })).isTrue();
        assertThat(work.offer(executor, () -> { })).isTrue();
        assertThat(work.offer(executor, () -> { })).isFalse();

        executor.queue.remove().run();

        assertThat(work.offer(executor, () -> { })).isTrue();
    }

    @Test
    void failingWork_freesItsPlace() {
        for (int i = 0; i < 5; i++) {
            assertThat(work.offer(executor, () -> {
                throw new IllegalStateException("broken");
            })).isTrue();
            assertThatThrownBy(() -> executor.queue.remove().run()).hasMessage("broken");
        }
    }

    @Test
    void executorThatWasShutDown_refusesWithoutLosingPlaces() {
        stopped.shutdown();
        for (int i = 0; i < 5; i++) {
            assertThat(work.offer(stopped, () -> { })).isFalse();
        }
        assertThat(work.offer(executor, () -> { })).isTrue();
        assertThat(work.offer(executor, () -> { })).isTrue();
    }

    /** Keeps the work so the test decides when it runs. */
    private static final class QueueOnlyExecutor extends AbstractExecutorService {

        private final Queue<Runnable> queue = new ArrayDeque<>();

        @Override
        public void execute(Runnable command) {
            queue.add(command);
        }

        @Override
        public void shutdown() {
            // no threads
        }

        @Override
        public List<Runnable> shutdownNow() {
            return List.of();
        }

        @Override
        public boolean isShutdown() {
            return false;
        }

        @Override
        public boolean isTerminated() {
            return false;
        }

        @Override
        public boolean awaitTermination(long timeout, TimeUnit unit) {
            return true;
        }
    }
}
