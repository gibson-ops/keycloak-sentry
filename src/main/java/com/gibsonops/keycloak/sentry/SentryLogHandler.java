package com.gibsonops.keycloak.sentry;

import io.sentry.SentryEvent;
import java.util.function.Consumer;
import org.jboss.logmanager.ExtHandler;
import org.jboss.logmanager.ExtLogRecord;

/**
 * A JBoss LogManager handler attached to Keycloak's root logger that sends qualifying
 * records to Sentry.
 *
 * <p>It extends {@link ExtHandler} on purpose: JBoss LogManager hands plain
 * {@code java.util.logging} handlers a pre-formatted copy of printf-style records, which
 * would put user names and IDs into the grouping key. An {@code ExtHandler} gets the
 * original record, so {@code getMessage()} is still the template.
 *
 * <p>Order of work, cheapest first: level and logger checks, then the thread check, then
 * formatting and request lookup, then the rate limit. Sending is asynchronous (the Sentry
 * SDK queues events on its own thread), and any failure here is swallowed: reporting must
 * never break Keycloak.
 */
final class SentryLogHandler extends ExtHandler {

    private static final ThreadLocal<Boolean> PUBLISHING = ThreadLocal.withInitial(() -> false);

    private final SentryEventBuilder builder;
    private final RateLimiter rateLimiter;
    private final Consumer<SentryEvent> sink;

    /**
     * @param builder turns records into events
     * @param config reporter settings
     * @param sink where events go (Sentry.captureEvent in production)
     */
    SentryLogHandler(SentryEventBuilder builder, SentryReporterConfig config, Consumer<SentryEvent> sink) {
        this.builder = builder;
        this.rateLimiter = new RateLimiter(config.maxEventsPerMinute(), System::currentTimeMillis);
        this.sink = sink;
        setLevel(config.minLevel());
    }

    @Override
    protected void doPublish(ExtLogRecord record) {
        if (record == null || PUBLISHING.get()) {
            return;
        }
        try {
            if (!builder.isCandidate(record.getLevel(), record.getLoggerName())) {
                return;
            }
            String thread = record.getThreadName() != null ? record.getThreadName() : Thread.currentThread().getName();
            if (thread.startsWith("Sentry")) {
                // The SDK's own sender threads: never report what happens there.
                return;
            }
            PUBLISHING.set(true);
            SentryEvent event = builder.build(
                    record.getLevel(),
                    record.getLoggerName(),
                    record.getMessage(),
                    formattedMessage(record),
                    record.getThrown(),
                    RequestInfo.current());
            if (event != null && rateLimiter.tryAcquire(SentryEventBuilder.groupingKey(event))) {
                event.setTag("thread", thread);
                sink.accept(event);
            }
        } catch (Throwable ignored) {
            // Reporting must never break the server.
        } finally {
            PUBLISHING.set(false);
        }
    }

    /** The record formatted, falling back to the raw message if its format string is broken. */
    private static String formattedMessage(ExtLogRecord record) {
        try {
            return record.getFormattedMessage();
        } catch (RuntimeException e) {
            return record.getMessage();
        }
    }
}
