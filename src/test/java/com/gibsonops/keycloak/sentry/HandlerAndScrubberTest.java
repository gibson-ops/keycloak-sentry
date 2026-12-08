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
        SentryEventBuilder builder = new SentryEventBuilder(config,
                new RateLimiter(config.maxEventsPerMinute(), System::currentTimeMillis));
        SentryLogHandler handler = new SentryLogHandler(builder, config, events::add);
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

        assertTrue(limiter.tryAcquire("k", RateLimiter.Bucket.WARNINGS));
        assertTrue(limiter.tryAcquire("k", RateLimiter.Bucket.WARNINGS));
        assertFalse(limiter.tryAcquire("k", RateLimiter.Bucket.WARNINGS));
        now.set(60_000);
        assertTrue(limiter.tryAcquire("k", RateLimiter.Bucket.WARNINGS));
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
    void scrubberCatchesOtherSecretShapes() {
        String[] leaks = {
            "GET /realms/s/protocol/openid-connect/auth?client_id=a&redirect_uri=https%3A%2F%2Fapp%2Fcb%3Fcode%3Dabc123",
            "subject_token=ya29-abc123 code_verifier=abc123 session_code=abc123",
            "{\"clientSecret\":\"abc123\",\"bindCredential\":\"abc123\"}",
            "{\"type\":\"password\",\"value\":\"abc123\"}",
            "otp=abc123&totp=abc123",
        };
        for (String leak : leaks) {
            String scrubbed = Scrubber.scrub(leak);
            assertFalse(scrubbed.contains("abc123"), leak + " -> " + scrubbed);
        }
    }

    @Test
    void diagnosticsAreKept() {
        String[] kept = {
            "status code: 502", "Error code: invalid_grant", "Error_Code: 42", "Keycloak: started",
            "Exit code: 1, keyId=rsa-generated, keystore: /opt/x.p12", "code_challenge_method: S256",
            "token_type: Bearer",
        };
        for (String text : kept) {
            assertEquals(text, Scrubber.scrub(text));
        }
    }

    @Test
    void moreSecretShapesAreRedacted() {
        assertEquals("PASSWORD: [redacted]", Scrubber.scrub("PASSWORD: hunter2"));
        assertFalse(Scrubber.scrub("{\"type\":\"password\",\"value\":\"ab\\\"cd-rest\"}").contains("cd-rest"));
        assertFalse(Scrubber.scrub("{\"password\":\"correct horse battery staple\"}").contains("horse"));
        assertEquals("uri:https://app/cb", Scrubber.scrub("uri:https://app/cb?foo=bar"));
    }

    @Test
    void slashRunsScrubInLinearTime() {
        for (String unit : new String[] {"-/", "=/", "(/", "http://"}) {
            String attack = unit.repeat(8192 / unit.length());
            long start = System.nanoTime();
            Scrubber.scrub(attack);
            long millis = (System.nanoTime() - start) / 1_000_000;
            assertTrue(millis < 50, unit + " run took " + millis + " ms");
        }
    }

    @Test
    void failedLoginFloodDoesNotCrowdOutOtherReports() {
        RateLimiter limiter = new RateLimiter(10, () -> 0L);
        int sent = 0;
        for (int issue = 0; issue < 50; issue++) {
            for (int i = 0; i < 10; i++) {
                if (limiter.tryAcquire("keycloak-event|LOGIN_ERROR|e" + issue, RateLimiter.Bucket.EVENTS)) {
                    sent++;
                }
            }
        }
        assertEquals(100, sent, "failed-login events capped at the overall ceiling");
        assertTrue(limiter.tryAcquire("exception|org.keycloak.x|java.lang.IllegalStateException", RateLimiter.Bucket.ERRORS));
        for (int issue = 0; issue < 50; issue++) {
            for (int i = 0; i < 10; i++) {
                limiter.tryAcquire("keycloak-log|w" + issue, RateLimiter.Bucket.WARNINGS);
            }
        }
        assertTrue(limiter.tryAcquire("keycloak-log|org.keycloak.x|Real error", RateLimiter.Bucket.ERRORS),
                "a warning flood leaves the error budget alone");
    }

    @Test
    void eventTitlesSurviveBeforeSend() {
        SentryEvent event = new SentryEventBuilder(SentryReporterConfig.fromEnv(Map.of("SENTRY_DSN", "x"))).build(
                java.util.logging.Level.WARNING, KeycloakEventLine.EVENTS_LOGGER, null,
                "type=\"CODE_TO_TOKEN_ERROR\", realmName=\"acme\", userId=\"null\", ipAddress=\"192.0.2.1\", error=\"invalid_code\"",
                null, RequestInfo.NONE);

        SentryEvent sent = SentryReporterProviderFactory.scrub(event);

        assertEquals("CODE_TO_TOKEN_ERROR: invalid_code", sent.getMessage().getMessage());
    }

    @Test
    void adminPrefixedKeysAreRedacted() {
        assertEquals("ADMIN_PASSWORD=[redacted]", Scrubber.scrub("ADMIN_PASSWORD=hunter2"));
        assertEquals("ADMIN_CLIENT_SECRET: [redacted]", Scrubber.scrub("ADMIN_CLIENT_SECRET: s3cr3t"));
    }

    @Test
    void nestedAndOtherSecretShapesAreRedacted() {
        String[] leaks = {
            "config={clientSecret=abc123, clientId=app}", "settings=[password=abc123]", "options=password=abc123",
            "passphrase=abc123", "accesstoken=abc123", "CLIENTSECRET=abc123", "privatekey=abc123",
            "password='abc123 two'", "token: 'abc123 def'", "secret=ab=abc123",
        };
        for (String leak : leaks) {
            String scrubbed = Scrubber.scrub(leak);
            assertFalse(scrubbed.contains("abc123"), leak + " -> " + scrubbed);
        }
        assertEquals("config={clientSecret=[redacted], clientId=app}", Scrubber.scrub("config={clientSecret=abc123, clientId=app}"));
    }

    @Test
    void bracketedSecretsAreRedacted() {
        String[] leaks = {
            "config={bindCredential=[abc123], vendor=[ad]}", "{clientSecret=[abc123]}", "\"password\": [\"abc123\"]",
            "password=(abc123)", "credentials={type=password, value=abc123}",
            "Cookie: KEYCLOAK_IDENTITY=x; KEYCLOAK_SESSION=abc123",
        };
        for (String leak : leaks) {
            String scrubbed = Scrubber.scrub(leak);
            assertFalse(scrubbed.contains("abc123"), leak + " -> " + scrubbed);
        }
        assertEquals("config={bindCredential=[[redacted]], vendor=[ad]}",
                Scrubber.scrub("config={bindCredential=[abc123], vendor=[ad]}"));
        assertEquals("settings=[password=[redacted]]", Scrubber.scrub("settings=[password=abc123]"));
    }

    @Test
    void moreDiagnosticsAreKept() {
        for (String text : new String[] {"http_status_code=404", "returnCode=7", "pass-through=yes", "error id #42 in Foo#bar"}) {
            assertEquals(text, Scrubber.scrub(text));
        }
    }

    @Test
    void repeatedPairsScrubInLinearTime() {
        for (String unit : new String[] {"a=", "a=a ", "x={", "k='v' ", "password=x ", "password=[", "key={[(", "x=["}) {
            String attack = unit.repeat(8192 / unit.length());
            long start = System.nanoTime();
            Scrubber.scrub(attack);
            long millis = (System.nanoTime() - start) / 1_000_000;
            assertTrue(millis < 50, unit + " run took " + millis + " ms");
        }
    }

    @Test
    void ordinaryQuestionMarksAndHashesAreKept() {
        assertEquals("issue #1234 and why?", Scrubber.scrub("issue #1234 and why?"));
        assertEquals("/cb", Scrubber.scrub("/cb?code=abc"));
    }

    @Test
    void longWordsScrubQuickly() {
        String word = "x".repeat(8000) + "=value";
        long start = System.nanoTime();
        Scrubber.scrub(word);
        long millis = (System.nanoTime() - start) / 1_000_000;
        assertTrue(millis < 50, "scrub took " + millis + " ms");
    }

    @Test
    void repeatedUrlsScrubInLinearTime() {
        String attack = "http://h/" + "http://".repeat(1200);
        long start = System.nanoTime();
        Scrubber.scrub(attack);
        long millis = (System.nanoTime() - start) / 1_000_000;
        assertTrue(millis < 50, "scrub took " + millis + " ms");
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
