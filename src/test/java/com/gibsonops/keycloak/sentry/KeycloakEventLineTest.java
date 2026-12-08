package com.gibsonops.keycloak.sentry;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;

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
    void linesWithoutATypeAreNotEvents() {
        assertNull(KeycloakEventLine.parse("Something else happened"));
        assertNull(KeycloakEventLine.parse(null));
    }

    @Test
    void requestPathYieldsRealmAndBrokerAlias() {
        RequestInfo broker = RequestInfo.fromPath("/realms/acme/broker/district-b-saml/endpoint", "1.2.3.4");
        assertEquals("acme", broker.realm());
        assertEquals("district-b-saml", broker.brokerAlias());
        assertEquals("1.2.3.4", broker.clientAddress());

        RequestInfo token = RequestInfo.fromPath("/realms/master/protocol/openid-connect/token", null);
        assertEquals("master", token.realm());
        assertNull(token.brokerAlias());

        assertNull(RequestInfo.fromPath("/health", null).realm());
    }
}
