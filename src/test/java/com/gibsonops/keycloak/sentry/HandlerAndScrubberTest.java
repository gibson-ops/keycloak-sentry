package com.gibsonops.keycloak.sentry;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.sentry.SentryEvent;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import org.jboss.logmanager.LogContext;
import org.junit.jupiter.api.Test;

/**
 * Exercises the handler through a real JBoss LogManager, which matters: LogManager treats
 * {@code ExtHandler}s differently from plain JUL handlers (printf records keep their template).
 */
class HandlerAndScrubberTest {

    private static List<SentryEvent> capture(Map<String, String> env, java.util.function.Consumer<org.jboss.logmanager.Logger> logs) {
        List<SentryEvent> events = new ArrayList<>();
        SentryReporterConfig config = SentryReporterConfig.fromEnv(env);
        SentryLogHandler handler = new SentryLogHandler(new SentryEventBuilder(config), config, events::add);
        LogContext context = LogContext.create();
        org.jboss.logmanager.Logger root = context.getLogger("");
        root.addHandler(handler);
        logs.accept(context.getLogger("org.keycloak.test"));
        return events;
    }

    @Test
    void printfRecordsKeepTheirTemplateForGrouping() {
        List<SentryEvent> events = capture(Map.of("SENTRY_DSN", "x"), logger -> {
            // Log printf-style records, as jboss-logging's warnf()/errorf() produce.
            logger.log(printf(logger, "Mapper '%s' failed for %s", "A", "first@example.org"));
            logger.log(printf(logger, "Mapper '%s' failed for %s", "B", "second@example.org"));
        });

        assertEquals(2, events.size());
        assertEquals(events.get(0).getFingerprints(), events.get(1).getFingerprints());
        assertEquals("Mapper 'A' failed for first@example.org", events.get(0).getMessage().getMessage());
        assertTrue(events.get(0).getFingerprints().contains("Mapper '%s' failed for %s"), events.get(0).getFingerprints().toString());
    }

    @Test
    void rateLimitCapsEventsPerIssue() {
        List<SentryEvent> events = capture(Map.of("SENTRY_DSN", "x", "KC_SENTRY_MAX_EVENTS_PER_MINUTE", "3"), logger -> {
            for (int i = 0; i < 10; i++) {
                logger.log(printf(logger, "Same problem %s", String.valueOf(i)));
            }
            logger.log(printf(logger, "Different problem %s", "x"));
        });

        assertEquals(4, events.size(), "3 of the repeated issue, 1 of the other");
    }

    @Test
    void rateLimiterResetsEachMinute() {
        AtomicLong now = new AtomicLong(0);
        RateLimiter limiter = new RateLimiter(2, now::get);

        assertTrue(limiter.tryAcquire("k"));
        assertTrue(limiter.tryAcquire("k"));
        assertFalse(limiter.tryAcquire("k"));
        now.set(60_000);
        assertTrue(limiter.tryAcquire("k"));
    }

    @Test
    void scrubberRemovesQueriesTokensAndCredentials() {
        String scrubbed = Scrubber.scrub(
                "GET https://kc.example.org/realms/acme/login-actions/action-token?key=eyJabc.def.ghi#frag "
                        + "password=hunter2 client_secret: s3cr3t Authorization: Bearer abc.def-123 "
                        + "id_token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.sig");

        assertFalse(scrubbed.contains("key="), scrubbed);
        assertFalse(scrubbed.contains("hunter2"), scrubbed);
        assertFalse(scrubbed.contains("s3cr3t"), scrubbed);
        assertFalse(scrubbed.contains("abc.def-123"), scrubbed);
        assertFalse(scrubbed.contains("eyJhbGciOiJIUzI1NiJ9"), scrubbed);
        assertTrue(scrubbed.contains("https://kc.example.org/realms/acme/login-actions/action-token"), scrubbed);
    }

    @Test
    void stripQueryKeepsOnlySchemeHostAndPath() {
        assertEquals("https://app.example.org/cb", Scrubber.stripQuery("https://app.example.org/cb?code=x#y"));
        assertEquals(Scrubber.REDACTED, Scrubber.stripQuery("not a url"));
    }

    @Test
    void beforeSendScrubsExceptionValues() {
        SentryEvent event = new SentryEvent();
        io.sentry.protocol.SentryException exception = new io.sentry.protocol.SentryException();
        exception.setValue("Response: {\"refresh_token\":\"rt-secret-value\"}");
        event.setExceptions(List.of(exception));

        SentryEvent scrubbed = SentryReporterProviderFactory.scrub(event);

        assertFalse(scrubbed.getExceptions().get(0).getValue().contains("rt-secret-value"));
    }

    private static org.jboss.logmanager.ExtLogRecord printf(org.jboss.logmanager.Logger logger, String format, Object... params) {
        org.jboss.logmanager.ExtLogRecord record = new org.jboss.logmanager.ExtLogRecord(
                java.util.logging.Level.WARNING, format, org.jboss.logmanager.ExtLogRecord.FormatStyle.PRINTF,
                HandlerAndScrubberTest.class.getName());
        record.setParameters(params);
        record.setLoggerName(logger.getName());
        return record;
    }
}
