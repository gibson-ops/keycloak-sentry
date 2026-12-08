package com.gibsonops.keycloak.sentry;

import io.sentry.SentryEvent;
import io.sentry.SentryLevel;
import io.sentry.protocol.Message;
import io.sentry.protocol.User;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.logging.Level;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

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
 * otherwise it may be a password typed into the wrong box, so only a short keyed hash is
 * sent (HMAC with a random key generated at startup and never stored, so it can't be
 * reversed by guessing; the same value hashes the same way until Keycloak restarts).
 *
 * <p>The rate limit is checked before any scrubbing or event assembly, so a flood of
 * failures costs little more than parsing.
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
            // Labels can't contain dots, so this backtracks only linearly. Letters-only TLD, so
            // "Pa55@word.1" (a password, not an address) doesn't pass.
            Pattern.compile("^[^@\\s]{1,64}@[A-Za-z0-9-]{1,63}(?:\\.[A-Za-z0-9-]{1,63}){0,9}\\.[A-Za-z]{2,63}$");

    // Normalizers for the fallback fingerprint, most specific first.
    private static final Pattern NORM_URL = Pattern.compile("https?://\\S++");
    private static final Pattern NORM_EMAIL = Pattern.compile("[^\\s@'\"<>(),;]++@[^\\s@'\"<>(),;]++");
    private static final Pattern NORM_UUID =
            Pattern.compile("(?i)\\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\b");
    private static final Pattern NORM_HEX = Pattern.compile("(?i)\\b[0-9a-f]{16,}+\\b");
    private static final Pattern NORM_NUMBER = Pattern.compile("\\b\\d++\\b");

    /** Per-process key for hashing unresolved usernames. Never stored or sent. */
    private static final byte[] HASH_KEY = randomKey();

    private final SentryReporterConfig config;
    private final RateLimiter rateLimiter;

    /** Builder without a rate limit (tests). */
    public SentryEventBuilder(SentryReporterConfig config) {
        this(config, null);
    }

    /**
     * @param config reporter settings
     * @param rateLimiter per-issue limit checked before events are assembled, or null for none
     */
    public SentryEventBuilder(SentryReporterConfig config, RateLimiter rateLimiter) {
        this.config = config;
        this.rateLimiter = rateLimiter;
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
        String eventError = line == null ? null : line.error();
        if (line != null && eventError == null) {
            if (!line.type().endsWith("_ERROR")) {
                // A success event logged at WARN (only if someone raised the listener's success level).
                return null;
            }
            // An error event whose error field couldn't be read: still report it.
            eventError = "unparsed";
        }
        if (line != null && config.ignoredEventErrors().contains(eventError)) {
            return null;
        }

        // Group key first, so a rate-limited record costs no scrubbing or assembly.
        String fingerprintBasis = null;
        String key;
        if (line != null) {
            key = "keycloak-event|" + line.type() + "|" + eventError;
        } else if (thrown != null) {
            key = "exception|" + logger + "|" + thrown.getClass().getName();
        } else {
            String basis = template == null ? String.valueOf(message) : template;
            fingerprintBasis = normalize(Scrubber.scrub(basis, Scrubber.MAX_SHORT_LENGTH));
            key = "keycloak-log|" + logger + "|" + fingerprintBasis;
        }
        RateLimiter.Bucket bucket = line != null
                ? RateLimiter.Bucket.EVENTS
                : thrown != null || level.intValue() >= Level.SEVERE.intValue()
                        ? RateLimiter.Bucket.ERRORS
                        : RateLimiter.Bucket.WARNINGS;
        if (rateLimiter != null && !rateLimiter.tryAcquire(key, bucket)) {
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
            applyEventLine(event, line, eventError, req);
        } else {
            event.setMessage(message(Scrubber.scrub(message)));
            if (fingerprintBasis != null) {
                event.setFingerprints(List.of("keycloak-log", logger, fingerprintBasis));
            }
        }
        return event;
    }

    private void applyEventLine(SentryEvent event, KeycloakEventLine line, String error, RequestInfo request) {
        String type = line.type();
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
            event.setExtra("kc." + key, Scrubber.scrub(value, Scrubber.MAX_SHORT_LENGTH));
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

    /** 32 random bytes; nextBytes never blocks on entropy, unlike generateSeed. */
    private static byte[] randomKey() {
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        return key;
    }

    private static String shortHash(String value) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(HASH_KEY, "HmacSHA256"));
            byte[] digest = mac.doFinal(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest, 0, 6);
        } catch (Exception e) {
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
            String clean = Scrubber.scrub(value, Scrubber.MAX_SHORT_LENGTH);
            // Sentry caps tag values at 200 characters.
            event.setTag(key, clean.length() > 200 ? clean.substring(0, 200) : clean);
        }
    }
}
