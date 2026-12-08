package com.gibsonops.keycloak.sentry;

import io.sentry.SentryEvent;
import io.sentry.SentryLevel;
import io.sentry.protocol.Message;
import io.sentry.protocol.User;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.logging.Level;

/**
 * Turns one Keycloak log record into a Sentry event, or decides to drop it.
 *
 * <p>Grouping, so each kind of failure becomes one Sentry issue rather than one per
 * occurrence:
 * <ul>
 *   <li>Keycloak event lines ({@code org.keycloak.events}): grouped by event type and error
 *       code, titled e.g. {@code LOGIN_ERROR: user_not_found}. Realm, client, identity
 *       provider, user and IP become tags and user fields.</li>
 *   <li>Records with an exception: Sentry's default grouping by stack trace.</li>
 *   <li>Other records: grouped by logger and the unformatted message template, so values
 *       substituted into the message (IDs, emails) don't split the issue.</li>
 * </ul>
 */
public final class SentryEventBuilder {

    private final SentryReporterConfig config;

    public SentryEventBuilder(SentryReporterConfig config) {
        this.config = config;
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
        if (level == null || level.intValue() < config.minLevel().intValue()) {
            return null;
        }
        String logger = loggerName == null ? "" : loggerName;
        if (isIgnoredLogger(logger)) {
            return null;
        }
        if (message != null
                && config.ignoredMessagePattern() != null
                && config.ignoredMessagePattern().matcher(message).find()) {
            return null;
        }

        SentryEvent event = new SentryEvent(thrown);
        event.setLevel(toSentryLevel(level));
        event.setLogger(logger);
        if (logger.length() > 0) {
            event.setTag("logger", logger);
        }
        applyRequest(event, request);

        KeycloakEventLine line = KeycloakEventLine.EVENTS_LOGGER.equals(logger)
                ? KeycloakEventLine.parse(message)
                : null;
        if (line != null) {
            if (line.error() != null && config.ignoredEventErrors().contains(line.error())) {
                return null;
            }
            applyEventLine(event, line, message, request);
        } else {
            event.setMessage(message(message));
            if (thrown == null) {
                event.setFingerprints(List.of("keycloak-log", logger, template == null ? String.valueOf(message) : template));
            }
        }
        return event;
    }

    private void applyEventLine(SentryEvent event, KeycloakEventLine line, String rawMessage, RequestInfo request) {
        String type = line.type();
        String error = line.error();
        event.setMessage(message(error == null ? type : type + ": " + error));

        List<String> fingerprint = new ArrayList<>(List.of("keycloak-event", type));
        if (error != null) {
            fingerprint.add(error);
        }
        event.setFingerprints(fingerprint);

        event.setTag("kc.event_type", type);
        setTagIfPresent(event, "kc.error", error);
        setTagIfPresent(event, "kc.realm", firstNonNull(line.get("realmName"), request.realm()));
        setTagIfPresent(event, "kc.client", line.get("clientId"));
        setTagIfPresent(event, "kc.identity_provider", firstNonNull(line.get("identity_provider"), request.brokerAlias()));
        setTagIfPresent(event, "kc.auth_method", line.get("auth_method"));

        String userId = line.get("userId");
        String username = line.get("username");
        String ip = firstNonNull(line.get("ipAddress"), request.clientAddress());
        if (userId != null || username != null || ip != null) {
            User user = new User();
            user.setId(userId);
            user.setUsername(username);
            if (username != null && username.contains("@")) {
                user.setEmail(username);
            }
            user.setIpAddress(ip);
            event.setUser(user);
        }

        for (Map.Entry<String, String> field : line.fields().entrySet()) {
            event.setExtra("kc." + field.getKey(), field.getValue());
        }
        event.setExtra("log_message", rawMessage);
    }

    private static void applyRequest(SentryEvent event, RequestInfo request) {
        if (request == null) {
            return;
        }
        setTagIfPresent(event, "http.path", request.path());
        setTagIfPresent(event, "kc.realm", request.realm());
        setTagIfPresent(event, "kc.identity_provider", request.brokerAlias());
    }

    private boolean isIgnoredLogger(String logger) {
        for (String prefix : SentryReporterConfig.ALWAYS_IGNORED_LOGGER_PREFIXES) {
            if (logger.startsWith(prefix)) {
                return true;
            }
        }
        for (String prefix : config.ignoredLoggerPrefixes()) {
            if (logger.startsWith(prefix)) {
                return true;
            }
        }
        return false;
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

    private static Message message(String text) {
        Message message = new Message();
        message.setMessage(text == null ? "(no message)" : text);
        return message;
    }

    private static void setTagIfPresent(SentryEvent event, String key, String value) {
        if (value != null && !value.isBlank()) {
            // Sentry caps tag values at 200 characters.
            event.setTag(key, value.length() > 200 ? value.substring(0, 200) : value);
        }
    }

    private static String firstNonNull(String a, String b) {
        return a != null ? a : b;
    }
}
