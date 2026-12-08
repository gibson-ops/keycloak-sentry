package com.gibsonops.keycloak.sentry;

import java.net.URI;
import java.util.regex.Pattern;

/**
 * Removes secrets from text before it leaves Keycloak.
 *
 * <ul>
 *   <li>URLs lose their query string and fragment, which can carry authorization codes,
 *       tokens and action-token keys.</li>
 *   <li>JWT-shaped strings (access, ID and refresh tokens) and {@code Bearer}/{@code Basic}
 *       credentials are redacted.</li>
 *   <li>{@code key=value} and {@code "key":"value"} pairs whose key names a credential
 *       are redacted.</li>
 * </ul>
 *
 * <p>This is a safety net applied to every message, exception value, tag and extra. The
 * event builder also uses an allowlist, so most sensitive fields never get this far.
 */
final class Scrubber {

    static final String REDACTED = "[redacted]";

    /** Inputs longer than this are truncated before scrubbing. */
    static final int MAX_LENGTH = 8192;

    private static final Pattern URL_QUERY = Pattern.compile("(https?://[^\\s\"'<>?#]*+)[?#][^\\s\"'<>]*+");

    private static final Pattern JWT =
            Pattern.compile("eyJ[A-Za-z0-9_-]{5,}+\\.[A-Za-z0-9_-]{5,}+\\.[A-Za-z0-9_-]*+");

    private static final String SECRET_KEYS =
            "access_token|refresh_token|id_token|token|code|key|client_secret|secret|password|passwd"
                    + "|SAMLResponse|SAMLRequest|session_state|assertion|authorization";

    // key=value (query or log style) and "key":"value" (JSON style).
    private static final Pattern SECRET_PAIR = Pattern.compile(
            "(?i)(\\b(?:" + SECRET_KEYS + ")\\b\"?\\s*[=:]\\s*\"?)([^\\s\"&,;}]++)");

    private static final Pattern BEARER = Pattern.compile("(?i)\\b(bearer|basic)\\s++[A-Za-z0-9._~+/=-]++");

    private Scrubber() {
    }

    /**
     * Scrubs one piece of text.
     *
     * @param text text to clean, may be null
     * @return the cleaned text, or null when the input was null
     */
    static String scrub(String text) {
        if (text == null || text.isEmpty()) {
            return text;
        }
        String s = text.length() > MAX_LENGTH ? text.substring(0, MAX_LENGTH) + "…" : text;
        s = URL_QUERY.matcher(s).replaceAll("$1");
        s = JWT.matcher(s).replaceAll(REDACTED);
        s = BEARER.matcher(s).replaceAll("$1 " + REDACTED);
        s = SECRET_PAIR.matcher(s).replaceAll("$1" + REDACTED);
        return s;
    }

    /**
     * Drops the query string and fragment from a URL, keeping scheme, host and path.
     *
     * @param url URL text, may be null
     * @return the URL without query and fragment, or {@link #REDACTED} when it doesn't parse
     */
    static String stripQuery(String url) {
        if (url == null) {
            return null;
        }
        try {
            URI uri = URI.create(url);
            String scheme = uri.getScheme();
            String authority = uri.getRawAuthority();
            String path = uri.getRawPath() == null ? "" : uri.getRawPath();
            if (scheme == null || authority == null) {
                return REDACTED;
            }
            return scheme + "://" + authority + path;
        } catch (IllegalArgumentException e) {
            return REDACTED;
        }
    }
}
