package com.gibsonops.keycloak.sentry;

import io.sentry.Sentry;
import io.sentry.SentryEvent;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.SimpleFormatter;
import org.jboss.logmanager.ExtLogRecord;

/**
 * A {@code java.util.logging} handler attached to Keycloak's root logger that sends
 * qualifying records to Sentry.
 *
 * <p>Sending is asynchronous (the Sentry SDK queues events on its own thread), so a
 * login request never waits on Sentry. Any failure here is swallowed: reporting must
 * never break Keycloak.
 */
final class SentryLogHandler extends Handler {

    private static final ThreadLocal<Boolean> PUBLISHING = ThreadLocal.withInitial(() -> false);

    private final SentryEventBuilder builder;
    private final SimpleFormatter fallbackFormatter = new SimpleFormatter();

    SentryLogHandler(SentryEventBuilder builder, SentryReporterConfig config) {
        this.builder = builder;
        setLevel(config.minLevel());
    }

    @Override
    public void publish(LogRecord record) {
        if (record == null || !isLoggable(record) || PUBLISHING.get()) {
            return;
        }
        PUBLISHING.set(true);
        try {
            SentryEvent event = builder.build(
                    record.getLevel(),
                    record.getLoggerName(),
                    record.getMessage(),
                    formattedMessage(record),
                    record.getThrown(),
                    RequestInfo.current());
            if (event != null) {
                event.setTag("thread", record instanceof ExtLogRecord ext && ext.getThreadName() != null
                        ? ext.getThreadName()
                        : Thread.currentThread().getName());
                Sentry.captureEvent(event);
            }
        } catch (Throwable ignored) {
            // Reporting must never break the server.
        } finally {
            PUBLISHING.set(false);
        }
    }

    /** JBoss records format themselves (printf or MessageFormat style); plain JUL records use the formatter. */
    private String formattedMessage(LogRecord record) {
        if (record instanceof ExtLogRecord ext) {
            return ext.getFormattedMessage();
        }
        return fallbackFormatter.formatMessage(record);
    }

    @Override
    public void flush() {
        // The Sentry SDK flushes on its own schedule and on close.
    }

    @Override
    public void close() {
        // Sentry itself is closed by the factory.
    }
}
