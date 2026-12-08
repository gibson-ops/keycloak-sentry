package com.gibsonops.keycloak.sentry;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import io.sentry.SentryEvent;
import io.sentry.SentryLevel;
import java.util.List;
import java.util.Map;
import java.util.logging.Level;
import org.junit.jupiter.api.Test;

class SentryEventBuilderTest {

    private static final String EVENTS = KeycloakEventLine.EVENTS_LOGGER;

    // Lines in the format Keycloak 26.8 writes (realm, clients, providers and IPs are made up).
    private static final String SAML_RELAYSTATE_EVENT =
            "type=\"LOGIN_ERROR\", realmId=\"realm-1\", realmName=\"acme\", clientId=\"null\", "
                    + "userId=\"null\", ipAddress=\"203.0.113.10\", error=\"invalid_saml_response\"";
    private static final String USER_NOT_FOUND_EVENT =
            "type=\"LOGIN_ERROR\", realmId=\"realm-1\", realmName=\"acme\", clientId=\"web-app\", "
                    + "userId=\"null\", ipAddress=\"192.168.1.5\", error=\"user_not_found\", auth_method=\"openid-connect\", "
                    + "username=\"someone@example.org\"";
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
        assertEquals("192.168.1.5", event.getUser().getIpAddress());
        assertNull(event.getUser().getId(), "\"null\" must be treated as absent");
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
    void templateKeepsSubstitutedValuesFromSplittingTheIssue() {
        SentryEventBuilder b = defaults();
        SentryEvent a = b.build(Level.WARNING, "org.keycloak.x", "Mapper '%s' failed", "Mapper 'A' failed", null, RequestInfo.NONE);
        SentryEvent c = b.build(Level.WARNING, "org.keycloak.x", "Mapper '%s' failed", "Mapper 'B' failed", null, RequestInfo.NONE);

        assertEquals(a.getFingerprints(), c.getFingerprints());
        assertEquals("Mapper 'A' failed", a.getMessage().getMessage());
    }

    @Test
    void exceptionsUseSentryStackTraceGrouping() {
        SentryEvent event = defaults().build(
                Level.SEVERE, "org.keycloak.services", "boom", "boom", new IllegalStateException("x"), RequestInfo.NONE);

        assertNotNull(event.getThrowable());
        assertNull(event.getFingerprints());
    }

    @Test
    void fullScopeAllowedWarningIsIgnoredByDefault() {
        assertNull(defaults().build(
                Level.WARNING,
                SentryReporterConfig.FULL_SCOPE_ALLOWED_LOGGER,
                "Client '%s' in the realm '%s' has 'Full scope allowed' switch enabled.",
                "Client 'web-app' in the realm 'acme' has 'Full scope allowed' switch enabled.",
                null,
                RequestInfo.NONE));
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
        assertNull(defaults().build(Level.SEVERE, "com.gibsonops.keycloak.sentry.SentryReporterProviderFactory", "x", "x", null, RequestInfo.NONE));
        assertNull(defaults().build(Level.SEVERE, "io.sentry.transport", "x", "x", null, RequestInfo.NONE));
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
    void customIgnoredLoggersReplaceTheDefault() {
        SentryEventBuilder b = builder(Map.of("SENTRY_DSN", "x", "KC_SENTRY_IGNORED_LOGGERS", "org.hibernate"));

        assertNull(b.build(Level.WARNING, "org.hibernate.orm.deprecation", "x", "x", null, RequestInfo.NONE));
        assertNotNull(b.build(Level.WARNING, SentryReporterConfig.FULL_SCOPE_ALLOWED_LOGGER, "x", "x", null, RequestInfo.NONE));
    }
}
