package com.gibsonops.keycloak.sentry;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Parses the log lines Keycloak's built-in {@code jboss-logging} event listener writes
 * under the {@code org.keycloak.events} logger.
 *
 * <ul>
 *   <li>User events: {@code type="LOGIN_ERROR", realmId="…", realmName="…", clientId="…",
 *       userId="…", [sessionId="…",] ipAddress="…", [error="…",] <details…>}</li>
 *   <li>Admin events: {@code operationType="CREATE", realmId="…", …, resourceType="…",
 *       resourcePath="…", [error="…",] <details…>}</li>
 * </ul>
 *
 * <p>Keycloak writes the fixed fields first and the event details (some of which a caller
 * controls, such as {@code redirect_uri} or {@code username}) after. Keycloak doesn't
 * escape backslashes in values, so a crafted detail can desynchronize parsing of the
 * fields that follow it. To keep a crafted value from overriding a trusted field, the first
 * occurrence of a key wins, including when its value is {@code "null"}.
 *
 * <p>Values may be quoted (Keycloak 26) or bare (older versions). The string {@code "null"}
 * is treated as absent.
 */
public final class KeycloakEventLine {

    /** Logger the jboss-logging event listener writes to. */
    public static final String EVENTS_LOGGER = "org.keycloak.events";

    /** Lines longer than this are truncated before parsing. */
    static final int MAX_LINE_LENGTH = 8192;

    // key="value with \"escapes\"" or key=bare-value. Possessive quantifiers: the regex
    // never backtracks or recurses per character, so long values can't overflow the stack.
    private static final Pattern PAIR =
            Pattern.compile("(\\w+)=(?:\"((?:[^\"\\\\]++|\\\\.)*+)\"|([^,\\s]++))");

    // An escaped quote followed by ", key=" inside a value means a trailing backslash in an
    // earlier value swallowed the closing quote: everything after it is unreliable.
    private static final Pattern DESYNC = Pattern.compile("\\\\\", \\w++=");

    private final Map<String, String> fields;
    private final boolean admin;

    private KeycloakEventLine(Map<String, String> fields, boolean admin) {
        this.fields = Collections.unmodifiableMap(fields);
        this.admin = admin;
    }

    /**
     * Parses an event log line.
     *
     * @param message the formatted log message
     * @return the parsed line, or null when it carries neither {@code type} nor {@code operationType}
     */
    public static KeycloakEventLine parse(String message) {
        if (message == null) {
            return null;
        }
        String line = message.length() > MAX_LINE_LENGTH ? message.substring(0, MAX_LINE_LENGTH) : message;
        Map<String, String> raw = new LinkedHashMap<>();
        Matcher m = PAIR.matcher(line);
        while (m.find()) {
            if (m.group(2) != null && DESYNC.matcher(m.group(2)).find()) {
                break;
            }
            String value = m.group(2) != null ? m.group(2).replace("\\\"", "\"") : m.group(3);
            // First occurrence wins, even "null", so later (caller-influenced) text can't override it.
            raw.putIfAbsent(m.group(1), value);
        }
        Map<String, String> fields = new LinkedHashMap<>();
        raw.forEach((k, v) -> {
            if (v != null && !v.isEmpty() && !"null".equals(v)) {
                fields.put(k, v);
            }
        });
        if (fields.containsKey("type")) {
            return new KeycloakEventLine(fields, false);
        }
        if (fields.containsKey("operationType")) {
            return new KeycloakEventLine(fields, true);
        }
        return null;
    }

    /** All parsed non-null fields, in line order. */
    public Map<String, String> fields() {
        return fields;
    }

    /** True for an admin event ({@code operationType=…}). */
    public boolean isAdminEvent() {
        return admin;
    }

    /**
     * Event type: e.g. {@code LOGIN_ERROR} for user events, {@code ADMIN_CREATE_USER} for
     * admin events (operation plus resource type).
     */
    public String type() {
        if (!admin) {
            return fields.get("type");
        }
        String resource = fields.get("resourceType");
        return "ADMIN_" + fields.get("operationType") + (resource == null ? "" : "_" + resource);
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
