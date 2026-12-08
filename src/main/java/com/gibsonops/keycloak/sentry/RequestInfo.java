package com.gibsonops.keycloak.sentry;

import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.keycloak.http.HttpRequest;
import org.keycloak.models.KeycloakSession;
import org.keycloak.utils.KeycloakSessionUtil;

/**
 * The HTTP request a log line was written during, when there is one.
 *
 * <p>Keycloak keeps the current session in a thread-local, so a log handler running on
 * the request thread can see the request path. That is how an error such as a missing
 * SAML {@code RelayState}, which names no identity provider, still gets tagged with one:
 * the provider's alias is in the path ({@code /realms/{realm}/broker/{alias}/…}).
 *
 * <p>Only the raw request is read ({@code getHttpRequest().getUri()}), never
 * {@code KeycloakContext.getUri()}: that one lazily creates a hostname provider inside the
 * session, which can break the session's own close if it happens while it is closing.
 *
 * @param path request path without the query string, or null
 * @param realm realm name from the path, or null
 * @param brokerAlias identity-provider alias from a {@code /broker/} path, or null
 * @param clientAddress remote address, or null
 */
public record RequestInfo(String path, String realm, String brokerAlias, String clientAddress) {

    static final RequestInfo NONE = new RequestInfo(null, null, null, null);

    // Not anchored at the start: Keycloak may run under a relative path such as /auth.
    private static final Pattern REALM_PATH = Pattern.compile("(?:^|/)realms/([^/]+)(?:/broker/([^/]+))?");

    /** Path segments after {@code /broker/} that are Keycloak endpoints, not provider aliases. */
    private static final Set<String> BROKER_ENDPOINTS = Set.of("after-first-broker-login", "after-post-broker-login");

    /**
     * Reads the current request from Keycloak's thread-local session.
     *
     * @return the request, or {@link #NONE} outside a request or on any failure
     */
    static RequestInfo current() {
        try {
            KeycloakSession session = KeycloakSessionUtil.getKeycloakSession();
            if (session == null || session.isClosed()) {
                return NONE;
            }
            HttpRequest request = session.getContext().getHttpRequest();
            if (request == null || request.getUri() == null) {
                return NONE;
            }
            String path = request.getUri().getRequestUri().getPath();
            String address = session.getContext().getConnection() == null
                    ? null
                    : session.getContext().getConnection().getRemoteAddr();
            return fromPath(path, address);
        } catch (Throwable t) {
            // Never let request lookup break logging (no request scope, shutdown, etc.).
            return NONE;
        }
    }

    /**
     * Builds request info from a path, extracting the realm and broker alias.
     *
     * @param path request path, or null
     * @param clientAddress remote address, or null
     * @return the parsed request info
     */
    static RequestInfo fromPath(String path, String clientAddress) {
        if (path == null) {
            return new RequestInfo(null, null, null, clientAddress);
        }
        Matcher m = REALM_PATH.matcher(path);
        String realm = null;
        String alias = null;
        if (m.find()) {
            realm = m.group(1);
            alias = m.group(2);
            if (alias != null && BROKER_ENDPOINTS.contains(alias)) {
                alias = null;
            }
        }
        return new RequestInfo(path, realm, alias, clientAddress);
    }
}
