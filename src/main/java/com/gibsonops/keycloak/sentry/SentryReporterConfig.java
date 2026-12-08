package com.gibsonops.keycloak.sentry;

import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.logging.Level;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Settings for the Sentry reporter, read from environment variables.
 *
 * <ul>
 *   <li>{@code SENTRY_DSN}: Sentry project DSN. Without it the reporter stays off.</li>
 *   <li>{@code SENTRY_ENVIRONMENT}, {@code SENTRY_RELEASE}: passed to Sentry as-is.</li>
 *   <li>{@code KC_SENTRY_MIN_LEVEL}: {@code WARN} (default) or {@code ERROR}.</li>
 *   <li>{@code KC_SENTRY_IGNORED_LOGGERS}: comma-separated logger-name prefixes to skip.
 *       Defaults to Keycloak's per-token-request "Full scope allowed" warning.</li>
 *   <li>{@code KC_SENTRY_IGNORED_EVENT_ERRORS}: comma-separated Keycloak event error codes
 *       to skip, such as {@code invalid_user_credentials}. Empty by default.</li>
 *   <li>{@code KC_SENTRY_IGNORED_MESSAGE_PATTERN}: optional regex; matching log messages are skipped.</li>
 * </ul>
 *
 * @param dsn Sentry DSN, or null when the reporter is off
 * @param environment Sentry environment name, or null
 * @param release Sentry release name, or null
 * @param minLevel lowest log level reported
 * @param ignoredLoggerPrefixes logger-name prefixes never reported
 * @param ignoredEventErrors Keycloak event error codes never reported
 * @param ignoredMessagePattern messages matching this are never reported, or null
 */
public record SentryReporterConfig(
        String dsn,
        String environment,
        String release,
        Level minLevel,
        List<String> ignoredLoggerPrefixes,
        Set<String> ignoredEventErrors,
        Pattern ignoredMessagePattern) {

    /** Logged at WARN on every token request for clients with "Full scope allowed" on. */
    static final String FULL_SCOPE_ALLOWED_LOGGER =
            "org.keycloak.protocol.oidc.endpoints.TokenEndpoint.full-scope-allowed";

    /** Loggers that are never reported, whatever the settings: our own and the SDK's, to avoid loops. */
    static final List<String> ALWAYS_IGNORED_LOGGER_PREFIXES =
            List.of("com.gibsonops.keycloak.sentry", "io.sentry");

    /** True when a DSN is set and the reporter should run. */
    public boolean enabled() {
        return dsn != null && !dsn.isBlank();
    }

    /**
     * Reads the settings from a variable map (normally {@code System.getenv()}).
     *
     * @param env environment variables
     * @return the parsed settings
     */
    public static SentryReporterConfig fromEnv(Map<String, String> env) {
        String ignoredLoggers = env.getOrDefault("KC_SENTRY_IGNORED_LOGGERS", FULL_SCOPE_ALLOWED_LOGGER);
        String messagePattern = blankToNull(env.get("KC_SENTRY_IGNORED_MESSAGE_PATTERN"));
        return new SentryReporterConfig(
                blankToNull(env.get("SENTRY_DSN")),
                blankToNull(env.get("SENTRY_ENVIRONMENT")),
                blankToNull(env.get("SENTRY_RELEASE")),
                parseLevel(env.get("KC_SENTRY_MIN_LEVEL")),
                splitList(ignoredLoggers),
                Set.copyOf(splitList(env.getOrDefault("KC_SENTRY_IGNORED_EVENT_ERRORS", ""))),
                messagePattern == null ? null : Pattern.compile(messagePattern));
    }

    /** {@code ERROR} maps to SEVERE; anything else, including unset, to WARNING. */
    static Level parseLevel(String value) {
        if (value != null && value.trim().equalsIgnoreCase("ERROR")) {
            return Level.SEVERE;
        }
        return Level.WARNING;
    }

    private static List<String> splitList(String value) {
        if (value == null) {
            return List.of();
        }
        return Arrays.stream(value.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .collect(Collectors.toUnmodifiableList());
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }
}
