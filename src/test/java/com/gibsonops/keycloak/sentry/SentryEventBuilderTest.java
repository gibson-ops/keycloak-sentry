package com.gibsonops.keycloak.sentry;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.sentry.SentryEvent;
import io.sentry.SentryLevel;
import java.util.List;
import java.util.Map;
import java.util.logging.Level;
import org.junit.jupiter.api.Test;

class SentryEventBuilderTest {

    private static final String EVENTS = KeycloakEventLine.EVENTS_LOGGER;

    // Lines in the format Keycloak 26.8 writes. Realm, clients, providers, users and IPs are made up.
    private static final String SAML_RELAYSTATE_EVENT =
            "type=\"LOGIN_ERROR\", realmId=\"realm-1\", realmName=\"acme\", clientId=\"null\", "
                    + "userId=\"null\", ipAddress=\"203.0.113.10\", error=\"invalid_saml_response\"";
    private static final String USER_NOT_FOUND_EVENT =
            "type=\"LOGIN_ERROR\", realmId=\"realm-1\", realmName=\"acme\", clientId=\"web-app\", "
                    + "userId=\"null\", sessionId=\"sess-123\", ipAddress=\"192.0.2.5\", error=\"user_not_found\", "
                    + "auth_method=\"openid-connect\", username=\"someone@example.org\", code_id=\"code-456\", "
                    + "redirect_uri=\"https://app.example.org/cb?code=SECRETCODE&state=abc\", authSessionParentId=\"ap-1\"";
    private static final String IDP_LINKED_EVENT =
            "type=\"IDENTITY_PROVIDER_LOGIN_ERROR\", realmId=\"realm-1\", realmName=\"acme\", clientId=\"web-app\", "
                    + "userId=\"5b1c\", ipAddress=\"203.0.113.20\", error=\"identityProviderAlreadyLinkedToCurrentUserMessage\", "
                    + "identity_provider=\"partner-saml\"";

    private static SentryEventBuilder builder(Map<String, String> env) {
        return new SentryEventBuilder(SentryReporterConfig.fromEnv(env));
    }

    private static SentryEventBuilder defaults() {
        return builder(Map.of("SENTRY_DSN", "https://key@example.invalid/1"));
    }

    @Test
    void keycloakEventLineIsGroupedByTypeAndError() {
        SentryEvent event = defaults().build(Level.WARNING, EVENTS, null, USER_NOT_FOUND_EVENT, null, RequestInfo.NONE);

        assertNotNull(event);
        assertEquals("LOGIN_ERROR: user_not_found", event.getMessage().getMessage());
        assertEquals(List.of("keycloak-event", "LOGIN_ERROR", "user_not_found"), event.getFingerprints());
        assertEquals(SentryLevel.WARNING, event.getLevel());
        assertEquals("user_not_found", event.getTag("kc.error"));
        assertEquals("acme", event.getTag("kc.realm"));
        assertEquals("web-app", event.getTag("kc.client"));
        assertEquals("someone@example.org", event.getUser().getUsername());
        assertEquals("someone@example.org", event.getUser().getEmail());
        assertEquals("192.0.2.5", event.getUser().getIpAddress());
        assertNull(event.getUser().getId(), "\"null\" must be treated as absent");
    }

    @Test
    void onlyAllowlistedEventFieldsAreSent() {
        SentryEvent event = defaults().build(Level.WARNING, EVENTS, null, USER_NOT_FOUND_EVENT, null, RequestInfo.NONE);

        Map<String, Object> extras = event.getExtras();
        assertFalse(extras.containsKey("kc.sessionId"));
        assertFalse(extras.containsKey("kc.code_id"));
        assertFalse(extras.containsKey("kc.authSessionParentId"));
        assertFalse(extras.containsKey("log_message"));
        assertFalse(extras.containsKey("kc.username"), "username goes in the user field only");
        assertEquals("https://app.example.org/cb", extras.get("kc.redirect_uri"));
        assertFalse(extras.toString().contains("SECRETCODE"));
    }

    @Test
    void unresolvedNonEmailUsernameIsHashed() {
        String line = USER_NOT_FOUND_EVENT.replace("someone@example.org", "hunter2-password!");

        SentryEvent event = defaults().build(Level.WARNING, EVENTS, null, line, null, RequestInfo.NONE);

        String username = event.getUser().getUsername();
        assertTrue(username.startsWith("unresolved:"), username);
        assertFalse(username.contains("hunter2"));
        assertNull(event.getUser().getEmail());
    }

    @Test
    void emailShapeCheck() {
        assertEquals("first.last@sub.example.co", SentryEventBuilder.safeUsername("first.last@sub.example.co", null));
        assertTrue(SentryEventBuilder.safeUsername("no-at-sign", null).startsWith("unresolved:"));
        assertTrue(SentryEventBuilder.safeUsername("pass word@x", null).startsWith("unresolved:"));
    }

    @Test
    void emailShapedPasswordIsNotTreatedAsAnEmail() {
        assertTrue(SentryEventBuilder.safeUsername("Pa55@word.1", null).startsWith("unresolved:"));
    }

    @Test
    void resolvedUsernameIsKeptEvenWhenNotAnEmail() {
        assertEquals("jdoe", SentryEventBuilder.safeUsername("jdoe", "user-id-1"));
    }

    @Test
    void identityProviderComesFromTheEventWhenPresent() {
        SentryEvent event = defaults().build(Level.WARNING, EVENTS, null, IDP_LINKED_EVENT, null, RequestInfo.NONE);

        assertEquals("partner-saml", event.getTag("kc.identity_provider"));
        assertEquals("5b1c", event.getUser().getId());
    }

    @Test
    void identityProviderFallsBackToTheBrokerPath() {
        RequestInfo request = RequestInfo.fromPath("/realms/acme/broker/district-a-saml/endpoint", "198.51.100.7");

        SentryEvent event = defaults().build(Level.WARNING, EVENTS, null, SAML_RELAYSTATE_EVENT, null, request);

        assertEquals("LOGIN_ERROR: invalid_saml_response", event.getMessage().getMessage());
        assertEquals("district-a-saml", event.getTag("kc.identity_provider"));
        assertEquals("/realms/acme/broker/district-a-saml/endpoint", event.getTag("http.path"));
    }

    @Test
    void successEventsAreNotReported() {
        String success = "type=\"LOGIN\", realmId=\"realm-1\", realmName=\"acme\", clientId=\"web-app\", "
                + "userId=\"u1\", ipAddress=\"192.0.2.5\", auth_method=\"openid-connect\"";
        assertNull(defaults().build(Level.WARNING, EVENTS, null, success, null, RequestInfo.NONE));
    }

    @Test
    void errorEventWithUnreadableErrorIsStillReported() {
        String line = "type=\"LOGIN_ERROR\", realmId=\"realm-1\", realmName=\"acme\"";

        SentryEvent event = defaults().build(Level.WARNING, EVENTS, null, line, null, RequestInfo.NONE);

        assertEquals("LOGIN_ERROR: unparsed", event.getMessage().getMessage());
    }

    @Test
    void failedAdminEventsAreGroupedByOperationAndResource() {
        String admin = "operationType=\"CREATE\", realmId=\"realm-1\", realmName=\"acme\", clientId=\"admin-cli\", "
                + "userId=\"u1\", ipAddress=\"192.0.2.5\", resourceType=\"USER\", resourcePath=\"users\", error=\"unknown_error\"";

        SentryEvent event = defaults().build(Level.WARNING, EVENTS, null, admin, null, RequestInfo.NONE);

        assertEquals("ADMIN_CREATE_USER: unknown_error", event.getMessage().getMessage());
        assertEquals(List.of("keycloak-event", "ADMIN_CREATE_USER", "unknown_error"), event.getFingerprints());
    }

    @Test
    void plainErrorIsGroupedByLoggerAndTemplate() {
        SentryEvent event = defaults().build(
                Level.SEVERE,
                "org.keycloak.broker.saml.SAMLEndpoint",
                "SAML RelayState parameter was null when it should be returned by the IDP",
                "SAML RelayState parameter was null when it should be returned by the IDP",
                null,
                RequestInfo.NONE);

        assertEquals(SentryLevel.ERROR, event.getLevel());
        assertEquals(
                List.of("keycloak-log", "org.keycloak.broker.saml.SAMLEndpoint",
                        "SAML RelayState parameter was null when it should be returned by the IDP"),
                event.getFingerprints());
    }

    @Test
    void valuesBuiltIntoMessagesDoNotSplitTheIssue() {
        SentryEventBuilder b = defaults();
        SentryEvent a = b.build(Level.WARNING, "org.keycloak.x", null,
                "Failed backchannel logout to: https://a.example.org/logout?x=1 for 3f2504e0-4f89-11d3-9a0c-0305e82c3301",
                null, RequestInfo.NONE);
        SentryEvent c = b.build(Level.WARNING, "org.keycloak.x", null,
                "Failed backchannel logout to: https://b.example.org/other for 9b2c1d4e-1111-2222-3333-444455556666",
                null, RequestInfo.NONE);

        assertEquals(a.getFingerprints(), c.getFingerprints());
    }

    @Test
    void messagesAreScrubbed() {
        SentryEvent event = defaults().build(Level.SEVERE, "org.keycloak.broker", null,
                "Unexpected response from token endpoint https://idp.example.org/token?code=abc123. "
                        + "Response: {\"access_token\":\"eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJl\",\"token_type\":\"bearer\"}",
                null, RequestInfo.NONE);

        String text = event.getMessage().getMessage();
        assertFalse(text.contains("abc123"), text);
        assertFalse(text.contains("eyJhbGciOiJSUzI1NiJ9"), text);
        assertTrue(text.contains("https://idp.example.org/token"), text);
    }

    @Test
    void exceptionsUseSentryStackTraceGrouping() {
        SentryEvent event = defaults().build(
                Level.SEVERE, "org.keycloak.services", "boom", "boom", new IllegalStateException("x"), RequestInfo.NONE);

        assertNotNull(event.getThrowable());
        assertNull(event.getFingerprints());
    }

    @Test
    void fingerprintsCarryNoSecrets() {
        SentryEvent event = defaults().build(Level.WARNING, "org.keycloak.x", null,
                "Invalid proxy credentials: password=hunter2 token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.sig",
                null, RequestInfo.NONE);

        String fingerprint = String.join("|", event.getFingerprints());
        assertFalse(fingerprint.contains("hunter2"), fingerprint);
        assertFalse(fingerprint.contains("eyJhbGciOiJIUzI1NiJ9"), fingerprint);
    }

    @Test
    void rateLimitIsCheckedBeforeAssembly() {
        SentryReporterConfig config = SentryReporterConfig.fromEnv(Map.of("SENTRY_DSN", "x"));
        SentryEventBuilder limited = new SentryEventBuilder(config, new RateLimiter(1, () -> 0L));

        assertNotNull(limited.build(Level.WARNING, EVENTS, null, USER_NOT_FOUND_EVENT, null, RequestInfo.NONE));
        assertNull(limited.build(Level.WARNING, EVENTS, null, USER_NOT_FOUND_EVENT, null, RequestInfo.NONE));
        assertNotNull(limited.build(Level.WARNING, EVENTS, null, IDP_LINKED_EVENT, null, RequestInfo.NONE));
    }

    @Test
    void unresolvedUsernameHashIsStableWithinAProcessButNotTheRawValue() {
        String a = SentryEventBuilder.safeUsername("weak123", null);
        assertEquals(a, SentryEventBuilder.safeUsername("weak123", null));
        assertFalse(a.contains("weak123"));
    }

    @Test
    void fullScopeAllowedWarningIsIgnoredByDefault() {
        assertFalse(defaults().isCandidate(Level.WARNING, SentryReporterConfig.FULL_SCOPE_ALLOWED_LOGGER));
    }

    @Test
    void belowMinimumLevelIsDropped() {
        assertNull(defaults().build(Level.INFO, "org.keycloak.x", "hi", "hi", null, RequestInfo.NONE));
        SentryEventBuilder errorsOnly = builder(Map.of("SENTRY_DSN", "x", "KC_SENTRY_MIN_LEVEL", "error"));
        assertNull(errorsOnly.build(Level.WARNING, EVENTS, null, USER_NOT_FOUND_EVENT, null, RequestInfo.NONE));
        assertNotNull(errorsOnly.build(Level.SEVERE, "org.keycloak.x", "bad", "bad", null, RequestInfo.NONE));
    }

    @Test
    void ownAndSdkLoggersAreNeverReported() {
        assertFalse(defaults().isCandidate(Level.SEVERE, "com.gibsonops.keycloak.sentry.SentryReporterProviderFactory"));
        assertFalse(defaults().isCandidate(Level.SEVERE, "io.sentry.transport"));
    }

    @Test
    void configuredEventErrorsAndMessagesAreIgnored() {
        SentryEventBuilder b = builder(Map.of(
                "SENTRY_DSN", "x",
                "KC_SENTRY_IGNORED_EVENT_ERRORS", "user_not_found, invalid_user_credentials",
                "KC_SENTRY_IGNORED_MESSAGE_PATTERN", "Deprecated features"));

        assertNull(b.build(Level.WARNING, EVENTS, null, USER_NOT_FOUND_EVENT, null, RequestInfo.NONE));
        assertNotNull(b.build(Level.WARNING, EVENTS, null, IDP_LINKED_EVENT, null, RequestInfo.NONE));
        assertNull(b.build(Level.WARNING, "org.keycloak.common.Profile", null,
                "Deprecated features twitter-broker:v1 enabled by default.", null, RequestInfo.NONE));
    }

    @Test
    void invalidIgnorePatternIsReportedNotFatal() {
        SentryReporterConfig config = SentryReporterConfig.fromEnv(Map.of(
                "SENTRY_DSN", "x", "KC_SENTRY_IGNORED_MESSAGE_PATTERN", "(", "KC_SENTRY_MAX_EVENTS_PER_MINUTE", "lots"));

        assertTrue(config.enabled());
        assertNull(config.ignoredMessagePattern());
        assertEquals(SentryReporterConfig.DEFAULT_MAX_EVENTS_PER_MINUTE, config.maxEventsPerMinute());
        assertEquals(2, config.problems().size());
    }

    @Test
    void customIgnoredLoggersReplaceTheDefault() {
        SentryEventBuilder b = builder(Map.of("SENTRY_DSN", "x", "KC_SENTRY_IGNORED_LOGGERS", "org.hibernate"));

        assertFalse(b.isCandidate(Level.WARNING, "org.hibernate.orm.deprecation"));
        assertTrue(b.isCandidate(Level.WARNING, SentryReporterConfig.FULL_SCOPE_ALLOWED_LOGGER));
    }
}
