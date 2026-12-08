package com.gibsonops.keycloak.sentry;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class KeycloakEventLineTest {

    @Test
    void parsesQuotedKeycloak26Lines() {
        KeycloakEventLine line = KeycloakEventLine.parse(
                "type=\"CODE_TO_TOKEN_ERROR\", realmId=\"r1\", clientId=\"app\", userId=\"null\", error=\"invalid_code\"");

        assertEquals("CODE_TO_TOKEN_ERROR", line.type());
        assertEquals("invalid_code", line.error());
        assertEquals("app", line.get("clientId"));
        assertFalse(line.fields().containsKey("userId"), "\"null\" values are dropped");
    }

    @Test
    void parsesBareValuesFromOlderVersions() {
        KeycloakEventLine line = KeycloakEventLine.parse(
                "type=LOGIN_ERROR, realmId=master, clientId=myapp, ipAddress=127.0.0.1, error=invalid_user_credentials");

        assertEquals("LOGIN_ERROR", line.type());
        assertEquals("invalid_user_credentials", line.error());
        assertEquals("127.0.0.1", line.get("ipAddress"));
    }

    @Test
    void keepsEscapedQuotesAndCommasInsideValues() {
        KeycloakEventLine line = KeycloakEventLine.parse(
                "type=\"LOGIN_ERROR\", redirect_uri=\"https://a.example/?x=1,2\", reason=\"said \\\"no\\\"\"");

        assertEquals("https://a.example/?x=1,2", line.get("redirect_uri"));
        assertEquals("said \"no\"", line.get("reason"));
    }

    @Test
    void laterTextCannotOverrideAnEarlierField() {
        // A crafted detail that tries to set userId after Keycloak already wrote userId="null".
        KeycloakEventLine line = KeycloakEventLine.parse(
                "type=\"LOGIN_ERROR\", userId=\"null\", ipAddress=\"192.0.2.1\", error=\"user_not_found\", "
                        + "username=\"x\\\", userId=\\\"victim\", identity_provider=\"spoofed\"");

        assertNull(line.get("userId"));
    }

    @Test
    void trailingBackslashCannotInjectAbsentFields() {
        // username ends in a backslash, so Keycloak's closing quote reads as escaped and the
        // following text would otherwise parse as an identity_provider field.
        KeycloakEventLine line = KeycloakEventLine.parse(
                "type=\"LOGIN_ERROR\", realmName=\"acme\", userId=\"null\", ipAddress=\"192.0.2.1\", "
                        + "error=\"user_not_found\", username=\"evil\\\", identity_provider=\"other-school\"");

        assertEquals("user_not_found", line.error());
        assertNull(line.get("identity_provider"));
        assertNull(line.get("username"));
    }

    @Test
    void quoteInCallerSuppliedClientIdDoesNotHideTheError() {
        // client_id = x", a=   (Keycloak escapes the quote, not backslashes)
        KeycloakEventLine line = KeycloakEventLine.parse(
                "type=\"LOGIN_ERROR\", realmId=\"r1\", realmName=\"acme\", clientId=\"x\\\", a=\", "
                        + "userId=\"null\", ipAddress=\"192.0.2.1\", error=\"client_not_found\"");

        assertEquals("client_not_found", line.error());
    }

    @Test
    void injectedErrorThroughClientIdIsIgnored() {
        // client_id = x\", error=\"fake1   -> Keycloak writes the quotes escaped, backslashes not.
        KeycloakEventLine line = KeycloakEventLine.parse(
                "type=\"LOGIN_ERROR\", realmId=\"r1\", realmName=\"acme\", clientId=\"x\\\\\", error=\\\\\"fake1\", "
                        + "userId=\"null\", ipAddress=\"192.0.2.1\", error=\"client_not_found\"");

        assertEquals("client_not_found", line.error());
    }

    @Test
    void bareValuesInAQuotedLineAreIgnored() {
        // client_id = \", error=evil, identity_provider=other, z=   -> written as clientId="\\", error=evil, …
        KeycloakEventLine line = KeycloakEventLine.parse(
                "type=\"LOGIN_ERROR\", realmId=\"r1\", realmName=\"acme\", clientId=\"\\\\\", error=evil, "
                        + "identity_provider=other, z=\", userId=\"null\", ipAddress=\"192.0.2.1\", error=\"client_not_found\"");

        assertEquals("client_not_found", line.error());
        assertNull(line.get("identity_provider"));
    }

    @Test
    void separatorTextCannotReplaceIpOrUserId() {
        // client_id = \", ipAddress=   -> written as clientId="\\", ipAddress=", userId="null", …
        KeycloakEventLine line = KeycloakEventLine.parse(
                "type=\"LOGIN_ERROR\", realmId=\"r1\", realmName=\"acme\", clientId=\"\\\\\", ipAddress=\", "
                        + "userId=\"null\", ipAddress=\"192.0.2.1\", error=\"client_not_found\"");

        assertEquals("192.0.2.1", line.get("ipAddress"));
        assertEquals("client_not_found", line.error());
    }

    @Test
    void federatedUserIdsAndZonedIpv6AreKept() {
        KeycloakEventLine line = KeycloakEventLine.parse(
                "type=\"LOGIN_ERROR\", realmName=\"acme\", clientId=\"web-app\", "
                        + "userId=\"f:3f2a1b4c-0000-4000-8000-123456789abc:first.last@example.org\", "
                        + "ipAddress=\"fe80::1%eth0\", error=\"invalid_user_credentials\"");

        assertEquals("f:3f2a1b4c-0000-4000-8000-123456789abc:first.last@example.org", line.get("userId"));
        assertEquals("fe80::1%eth0", line.get("ipAddress"));
    }

    @Test
    void longWordRunsParseInLinearTime() {
        String run = "a".repeat(8000);
        String text = "type=\"LOGIN_ERROR\", clientId=\"\\\\\", " + run + ", error=\"client_not_found\"";
        long start = System.nanoTime();
        KeycloakEventLine line = KeycloakEventLine.parse(text);
        long millis = (System.nanoTime() - start) / 1_000_000;
        assertTrue(millis < 50, "parse took " + millis + " ms");
        assertEquals("client_not_found", line.error());
    }

    @Test
    void veryLongValuesDoNotBreakParsing() {
        String longValue = "a".repeat(200_000);
        KeycloakEventLine line = KeycloakEventLine.parse(
                "type=\"LOGIN_ERROR\", error=\"invalid_redirect_uri\", redirect_uri=\"https://x.example/" + longValue + "\"");

        assertEquals("LOGIN_ERROR", line.type());
        assertEquals("invalid_redirect_uri", line.error());
    }

    @Test
    void adminEventLines() {
        KeycloakEventLine line = KeycloakEventLine.parse(
                "operationType=\"DELETE\", realmId=\"r1\", resourceType=\"CLIENT\", error=\"x\"");

        assertTrue(line.isAdminEvent());
        assertEquals("ADMIN_DELETE_CLIENT", line.type());
    }

    @Test
    void linesWithoutATypeAreNotEvents() {
        assertNull(KeycloakEventLine.parse("Something else happened"));
        assertNull(KeycloakEventLine.parse(null));
    }

    @Test
    void requestPathYieldsRealmAndBrokerAlias() {
        RequestInfo broker = RequestInfo.fromPath("/realms/acme/broker/district-b-saml/endpoint", "192.0.2.4");
        assertEquals("acme", broker.realm());
        assertEquals("district-b-saml", broker.brokerAlias());
        assertEquals("192.0.2.4", broker.clientAddress());

        assertNull(RequestInfo.fromPath("/realms/acme/broker/after-first-broker-login", null).brokerAlias());

        RequestInfo prefixed = RequestInfo.fromPath("/auth/realms/acme/broker/district-b-saml/endpoint", null);
        assertEquals("acme", prefixed.realm());
        assertEquals("district-b-saml", prefixed.brokerAlias());

        RequestInfo token = RequestInfo.fromPath("/realms/master/protocol/openid-connect/token", null);
        assertEquals("master", token.realm());
        assertNull(token.brokerAlias());

        assertNull(RequestInfo.fromPath("/health", null).realm());
    }
}
