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
 * <p>Values may be quoted (Keycloak 26) or bare (older versions, or the listener's
 * {@code quotes} option set to none). In a quoted line, bare values are ignored: they can
 * only be text a caller smuggled in. The string {@code "null"} is treated as absent.
 */
public final class KeycloakEventLine {

    /** Logger the jboss-logging event listener writes to. */
    public static final String EVENTS_LOGGER = "org.keycloak.events";

    /** Lines longer than this are truncated before parsing. */
    static final int MAX_LINE_LENGTH = 8192;

    // key="value with \"escapes\"" or key=bare-value. Possessive quantifiers: the regex
    // never backtracks or recurses per character, so long values can't overflow the stack.
    private static final Pattern PAIR =
            Pattern.compile("(?<!\\w)(\\w++)=(?:\"((?:[^\"\\\\]++|\\\\.)*+)\"|([^,\\s]++))");

    // In a detail value, an escaped quote followed by ", key=" means a trailing backslash
    // swallowed the closing quote, so the details after it are unreliable. Not applied to
    // the fixed prefix (which ends at error= or resourcePath=): Keycloak escapes quotes but
    // not backslashes, so a caller-supplied client_id containing a quote looks the same, and
    // stopping there would hide the event's error.
    private static final Pattern DESYNC = Pattern.compile("\\\\\", \\w++=");

    // Shapes Keycloak's own values take. Text injected through a caller-supplied value always
    // starts with a backslash (Keycloak escapes the quote that would end the value), so it
    // never matches these, and any value starting with a backslash is ignored outright.
    private static final Pattern TYPE_SHAPE = Pattern.compile("[A-Z][A-Z0-9_]{0,63}");
    private static final Pattern ERROR_SHAPE = Pattern.compile("[A-Za-z][A-Za-z0-9_.-]{0,99}");
    private static final Pattern ALIAS_SHAPE = Pattern.compile("[A-Za-z0-9._-]{1,255}");
    // IPv4, IPv6, IPv6 with a zone ID (fe80::1%eth0). User IDs aren't shape-checked: federated
    // users have IDs like "f:<uuid>:john.smith"; the separator check covers injection there.
    private static final Pattern IP_SHAPE = Pattern.compile("[0-9A-Za-z:.%_-]{2,64}");
    // Keycloak's own separator text captured as a value: proof the parse is out of step.
    private static final Pattern SEPARATOR_VALUE = Pattern.compile(", \\w++=");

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
        // Keycloak 26 quotes every value. A caller can't produce an unescaped quote, so in a
        // quoted line a bare value can only be injected text: ignore it.
        boolean quotedLine = line.startsWith("type=\"") || line.startsWith("operationType=\"");
        Matcher m = PAIR.matcher(line);
        boolean inDetails = false;
        while (m.find()) {
            if (inDetails && m.group(2) != null && DESYNC.matcher(m.group(2)).find()) {
                break;
            }
            if ("error".equals(m.group(1)) || "resourcePath".equals(m.group(1))) {
                inDetails = true;
            }
            String key = m.group(1);
            if (quotedLine && m.group(2) == null) {
                continue;
            }
            String value = m.group(2) != null ? m.group(2).replace("\\\"", "\"") : m.group(3);
            if (value != null && (value.startsWith("\\") || SEPARATOR_VALUE.matcher(value).matches()
                    || !hasExpectedShape(key, value))) {
                // Injected or malformed: skip it, so the real field later in the line still counts.
                continue;
            }
            // First occurrence wins, even "null", so later (caller-influenced) text can't override it.
            raw.putIfAbsent(key, value);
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

    /** Fields Keycloak fills from its own enums and constants must look like them. */
    private static boolean hasExpectedShape(String key, String value) {
        if ("null".equals(value)) {
            return true;
        }
        return switch (key) {
            case "type", "operationType", "resourceType" -> TYPE_SHAPE.matcher(value).matches();
            case "error" -> ERROR_SHAPE.matcher(value).matches();
            case "identity_provider" -> ALIAS_SHAPE.matcher(value).matches();
            case "ipAddress" -> IP_SHAPE.matcher(value).matches();
            default -> true;
        };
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
