package com.gibsonops.keycloak.sentry;

import io.sentry.SentryEvent;
import io.sentry.SentryLevel;
import io.sentry.protocol.Message;
import io.sentry.protocol.User;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.logging.Level;
import java.util.regex.Pattern;

/**
 * Turns one Keycloak log record into a Sentry event, or decides to drop it.
 *
 * <p>Grouping, so each kind of failure becomes one Sentry issue rather than one per
 * occurrence:
 * <ul>
 *   <li>Keycloak event lines ({@code org.keycloak.events}): grouped by event type and error
 *       code, titled e.g. {@code LOGIN_ERROR: user_not_found}.</li>
 *   <li>Records with an exception: Sentry's default grouping by stack trace.</li>
 *   <li>Other records: grouped by logger and the unformatted message template, with IDs,
 *       numbers, emails and URLs normalized so values built into the text don't split the issue.</li>
 * </ul>
 *
 * <p>Data minimization for event lines: only an allowlist of fields is sent (see
 * {@link #EVENT_FIELDS}); session IDs, codes, token IDs, names and free-text details are
 * not. {@code redirect_uri} loses its query string. A username that didn't resolve to an
 * account (e.g. {@code user_not_found}) is sent only if it looks like an email address;
 * otherwise it may be a password typed into the wrong box, so only a short hash is sent.
 */
public final class SentryEventBuilder {

    /** Event-line fields sent to Sentry. Everything else Keycloak writes is dropped. */
    static final Set<String> EVENT_FIELDS = Set.of(
            "type", "operationType", "resourceType", "realmName", "clientId", "userId", "ipAddress",
            "error", "username", "identity_provider", "auth_method", "auth_type", "grant_type",
            "redirect_uri");

    /** Longest message the ignore pattern is matched against. */
    static final int MAX_PATTERN_INPUT = 2000;

    private static final Pattern EMAIL =
            Pattern.compile("^[^@\\s]{1,64}@[A-Za-z0-9-]{1,63}+(?:\\.[A-Za-z0-9-]{1,63}+){1,10}+$");

    // Normalizers for the fallback fingerprint, most specific first.
    private static final Pattern NORM_URL = Pattern.compile("https?://\\S++");
    private static final Pattern NORM_EMAIL = Pattern.compile("[^\\s@'\"<>(),;]++@[^\\s@'\"<>(),;]++");
    private static final Pattern NORM_UUID =
            Pattern.compile("(?i)\\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\b");
    private static final Pattern NORM_HEX = Pattern.compile("(?i)\\b[0-9a-f]{16,}+\\b");
    private static final Pattern NORM_NUMBER = Pattern.compile("\\b\\d++\\b");

    private final SentryReporterConfig config;

    public SentryEventBuilder(SentryReporterConfig config) {
        this.config = config;
    }

    /**
     * Cheap first check, before any formatting or request lookup.
     *
     * @param level JUL level of the record
     * @param loggerName logger name, may be null
     * @return false when the record is below the level or from an ignored logger
     */
    public boolean isCandidate(Level level, String loggerName) {
        if (level == null || level.intValue() < config.minLevel().intValue()) {
            return false;
        }
        String logger = loggerName == null ? "" : loggerName;
        for (String prefix : SentryReporterConfig.ALWAYS_IGNORED_LOGGER_PREFIXES) {
            if (logger.startsWith(prefix)) {
                return false;
            }
        }
        for (String prefix : config.ignoredLoggerPrefixes()) {
            if (logger.startsWith(prefix)) {
                return false;
            }
        }
        return true;
    }

    /**
     * Builds the Sentry event for a record.
     *
     * @param level JUL level of the record
     * @param loggerName logger name, may be null
     * @param template unformatted message template, may be null
     * @param message formatted message, may be null
     * @param thrown attached exception, or null
     * @param request request the record was logged during
     * @return the event to send, or null when the record should not be reported
     */
    public SentryEvent build(
            Level level,
            String loggerName,
            String template,
            String message,
            Throwable thrown,
            RequestInfo request) {
        if (!isCandidate(level, loggerName)) {
            return null;
        }
        String logger = loggerName == null ? "" : loggerName;
        if (message != null && config.ignoredMessagePattern() != null) {
            String input = message.length() > MAX_PATTERN_INPUT ? message.substring(0, MAX_PATTERN_INPUT) : message;
            if (config.ignoredMessagePattern().matcher(input).find()) {
                return null;
            }
        }
        RequestInfo req = request == null ? RequestInfo.NONE : request;

        KeycloakEventLine line = KeycloakEventLine.EVENTS_LOGGER.equals(logger)
                ? KeycloakEventLine.parse(message)
                : null;
        if (line != null && line.error() == null) {
            // A success event logged at WARN (only if someone raised the listener's success level).
            return null;
        }
        if (line != null && config.ignoredEventErrors().contains(line.error())) {
            return null;
        }

        SentryEvent event = new SentryEvent(thrown);
        event.setLevel(toSentryLevel(level));
        event.setLogger(logger);
        if (!logger.isEmpty()) {
            event.setTag("logger", logger);
        }
        setTagIfPresent(event, "http.path", req.path());
        setTagIfPresent(event, "kc.realm", req.realm());
        setTagIfPresent(event, "kc.identity_provider", req.brokerAlias());

        if (line != null) {
            applyEventLine(event, line, req);
        } else {
            event.setMessage(message(Scrubber.scrub(message)));
            if (thrown == null) {
                String basis = template == null ? String.valueOf(message) : template;
                event.setFingerprints(List.of("keycloak-log", logger, normalize(basis)));
            }
        }
        return event;
    }

    /**
     * Key the rate limiter counts against: the fingerprint, or the logger and exception type.
     *
     * @param event a built event
     * @return the grouping key
     */
    static String groupingKey(SentryEvent event) {
        if (event.getFingerprints() != null && !event.getFingerprints().isEmpty()) {
            return String.join("|", event.getFingerprints());
        }
        Throwable t = event.getThrowable();
        return "exception|" + event.getLogger() + "|" + (t == null ? "" : t.getClass().getName());
    }

    private void applyEventLine(SentryEvent event, KeycloakEventLine line, RequestInfo request) {
        String type = line.type();
        String error = line.error();
        event.setMessage(message(type + ": " + error));
        event.setFingerprints(new ArrayList<>(List.of("keycloak-event", type, error)));

        event.setTag("kc.event_type", type);
        setTagIfPresent(event, "kc.error", error);
        setTagIfPresent(event, "kc.realm", line.get("realmName"));
        setTagIfPresent(event, "kc.client", line.get("clientId"));
        if (line.get("identity_provider") != null) {
            setTagIfPresent(event, "kc.identity_provider", line.get("identity_provider"));
        }
        setTagIfPresent(event, "kc.auth_method", line.get("auth_method"));

        String userId = line.get("userId");
        String username = safeUsername(line.get("username"), userId);
        String ip = line.get("ipAddress") != null ? line.get("ipAddress") : request.clientAddress();
        if (userId != null || username != null || ip != null) {
            User user = new User();
            user.setId(userId);
            user.setUsername(username);
            if (username != null && EMAIL.matcher(username).matches()) {
                user.setEmail(username);
            }
            user.setIpAddress(ip);
            event.setUser(user);
        }

        for (String key : EVENT_FIELDS) {
            String value = line.get(key);
            if (value == null || "username".equals(key)) {
                continue;
            }
            if ("redirect_uri".equals(key)) {
                value = Scrubber.stripQuery(value);
            }
            event.setExtra("kc." + key, Scrubber.scrub(value));
        }
    }

    /**
     * The username to send. Resolved accounts (userId present) and email-shaped values are
     * kept; anything else becomes a short hash, since a failed login's "username" is
     * sometimes the password typed into the wrong field.
     */
    static String safeUsername(String username, String userId) {
        if (username == null) {
            return null;
        }
        if (userId != null || EMAIL.matcher(username).matches()) {
            return username;
        }
        return "unresolved:" + shortHash(username);
    }

    /** Normalizes values out of a message so it can serve as a stable grouping key. */
    static String normalize(String text) {
        String s = text.length() > 500 ? text.substring(0, 500) : text;
        s = NORM_URL.matcher(s).replaceAll("<url>");
        s = NORM_EMAIL.matcher(s).replaceAll("<email>");
        s = NORM_UUID.matcher(s).replaceAll("<uuid>");
        s = NORM_HEX.matcher(s).replaceAll("<hex>");
        s = NORM_NUMBER.matcher(s).replaceAll("<n>");
        return s;
    }

    static SentryLevel toSentryLevel(Level level) {
        if (level.intValue() >= Level.SEVERE.intValue()) {
            return SentryLevel.ERROR;
        }
        if (level.intValue() >= Level.WARNING.intValue()) {
            return SentryLevel.WARNING;
        }
        return SentryLevel.INFO;
    }

    private static String shortHash(String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest, 0, 6);
        } catch (NoSuchAlgorithmException e) {
            return "?";
        }
    }

    private static Message message(String text) {
        Message message = new Message();
        message.setMessage(text == null ? "(no message)" : text);
        return message;
    }

    private static void setTagIfPresent(SentryEvent event, String key, String value) {
        if (value != null && !value.isBlank()) {
            String clean = Scrubber.scrub(value);
            // Sentry caps tag values at 200 characters.
            event.setTag(key, clean.length() > 200 ? clean.substring(0, 200) : clean);
        }
    }
}
