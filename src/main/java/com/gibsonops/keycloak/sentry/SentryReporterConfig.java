package com.gibsonops.keycloak.sentry;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.logging.Level;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;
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
 *   <li>{@code KC_SENTRY_IGNORED_MESSAGE_PATTERN}: optional regex; matching log messages are
 *       skipped. An invalid pattern is reported at startup and ignored.</li>
 *   <li>{@code KC_SENTRY_MAX_EVENTS_PER_MINUTE}: events per issue per minute (default 10;
 *       0 turns the limit off).</li>
 * </ul>
 *
 * @param dsn Sentry DSN, or null when the reporter is off
 * @param environment Sentry environment name, or null
 * @param release Sentry release name, or null
 * @param minLevel lowest log level reported
 * @param ignoredLoggerPrefixes logger-name prefixes never reported
 * @param ignoredEventErrors Keycloak event error codes never reported
 * @param ignoredMessagePattern messages matching this are never reported, or null
 * @param maxEventsPerMinute events allowed per issue per minute; 0 or less for no limit
 * @param problems configuration problems to report at startup (e.g. an invalid regex)
 */
public record SentryReporterConfig(
        String dsn,
        String environment,
        String release,
        Level minLevel,
        List<String> ignoredLoggerPrefixes,
        Set<String> ignoredEventErrors,
        Pattern ignoredMessagePattern,
        int maxEventsPerMinute,
        List<String> problems) {

    /** Logged at WARN on every token request for clients with "Full scope allowed" on. */
    static final String FULL_SCOPE_ALLOWED_LOGGER =
            "org.keycloak.protocol.oidc.endpoints.TokenEndpoint.full-scope-allowed";

    /** Loggers that are never reported, whatever the settings: our own and the SDK's, to avoid loops. */
    static final List<String> ALWAYS_IGNORED_LOGGER_PREFIXES =
            List.of("com.gibsonops.keycloak.sentry", "io.sentry");

    static final int DEFAULT_MAX_EVENTS_PER_MINUTE = 10;

    /** A config with the reporter off, used when the settings can't be read at all. */
    static SentryReporterConfig disabled(String problem) {
        return new SentryReporterConfig(null, null, null, Level.WARNING, List.of(), Set.of(), null,
                DEFAULT_MAX_EVENTS_PER_MINUTE, List.of(problem));
    }

    /** True when a DSN is set and the reporter should run. */
    public boolean enabled() {
        return dsn != null && !dsn.isBlank();
    }

    /**
     * Reads the settings from a variable map (normally {@code System.getenv()}). Never throws
     * for bad values: problems are collected in {@link #problems()} and defaults used instead.
     *
     * @param env environment variables
     * @return the parsed settings
     */
    public static SentryReporterConfig fromEnv(Map<String, String> env) {
        List<String> problems = new ArrayList<>();

        Pattern messagePattern = null;
        String patternText = blankToNull(env.get("KC_SENTRY_IGNORED_MESSAGE_PATTERN"));
        if (patternText != null) {
            try {
                messagePattern = Pattern.compile(patternText);
            } catch (PatternSyntaxException e) {
                problems.add("KC_SENTRY_IGNORED_MESSAGE_PATTERN is not a valid regex and is ignored: "
                        + e.getDescription());
            }
        }

        int maxPerMinute = DEFAULT_MAX_EVENTS_PER_MINUTE;
        String maxText = blankToNull(env.get("KC_SENTRY_MAX_EVENTS_PER_MINUTE"));
        if (maxText != null) {
            try {
                maxPerMinute = Integer.parseInt(maxText);
            } catch (NumberFormatException e) {
                problems.add("KC_SENTRY_MAX_EVENTS_PER_MINUTE is not a number and is ignored");
            }
        }

        String ignoredLoggers = env.getOrDefault("KC_SENTRY_IGNORED_LOGGERS", FULL_SCOPE_ALLOWED_LOGGER);
        return new SentryReporterConfig(
                blankToNull(env.get("SENTRY_DSN")),
                blankToNull(env.get("SENTRY_ENVIRONMENT")),
                blankToNull(env.get("SENTRY_RELEASE")),
                parseLevel(env.get("KC_SENTRY_MIN_LEVEL")),
                splitList(ignoredLoggers),
                Set.copyOf(splitList(env.getOrDefault("KC_SENTRY_IGNORED_EVENT_ERRORS", ""))),
                messagePattern,
                maxPerMinute,
                List.copyOf(problems));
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
