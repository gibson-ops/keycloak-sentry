package com.gibsonops.keycloak.sentry;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Parses the log lines Keycloak's built-in {@code jboss-logging} event listener writes
 * under the {@code org.keycloak.events} logger, for example:
 *
 * <pre>type="LOGIN_ERROR", realmId="…", clientId="null", ipAddress="1.2.3.4", error="user_not_found"</pre>
 *
 * Values may be quoted (Keycloak 26) or bare (older versions). The string {@code "null"}
 * is treated as absent.
 */
public final class KeycloakEventLine {

    /** Logger the jboss-logging event listener writes to. */
    public static final String EVENTS_LOGGER = "org.keycloak.events";

    // key="value with \"escapes\"" or key=bare-value
    private static final Pattern PAIR =
            Pattern.compile("(\\w+)=(?:\"((?:[^\"\\\\]|\\\\.)*)\"|([^,\\s]+))");

    private final Map<String, String> fields;

    private KeycloakEventLine(Map<String, String> fields) {
        this.fields = Collections.unmodifiableMap(fields);
    }

    /**
     * Parses an event log line.
     *
     * @param message the formatted log message
     * @return the parsed line, or null when it carries no {@code type} field
     */
    public static KeycloakEventLine parse(String message) {
        if (message == null) {
            return null;
        }
        Map<String, String> fields = new LinkedHashMap<>();
        Matcher m = PAIR.matcher(message);
        while (m.find()) {
            String value = m.group(2) != null ? m.group(2).replace("\\\"", "\"") : m.group(3);
            if (value != null && !value.isEmpty() && !"null".equals(value)) {
                fields.putIfAbsent(m.group(1), value);
            }
        }
        return fields.containsKey("type") ? new KeycloakEventLine(fields) : null;
    }

    /** All parsed fields, in line order. */
    public Map<String, String> fields() {
        return fields;
    }

    /** Event type, such as {@code LOGIN_ERROR}. */
    public String type() {
        return fields.get("type");
    }

    /** Error code, such as {@code user_not_found}, or null. */
    public String error() {
        return fields.get("error");
    }

    /** Named field, or null. */
    public String get(String key) {
        return fields.get(key);
    }
}
