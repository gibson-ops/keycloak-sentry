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
 * <p>This is a safety net applied to every message, exception value, tag, extra and
 * fingerprint. The event builder also uses an allowlist, so most sensitive fields never get
 * this far. It can't recognize an opaque token in free text that has no key name beside it.
 */
final class Scrubber {

    static final String REDACTED = "[redacted]";

    /** Messages longer than this are truncated before scrubbing. */
    static final int MAX_LENGTH = 8192;

    /** Tags, extras and fingerprints longer than this are truncated before scrubbing. */
    static final int MAX_SHORT_LENGTH = 1024;

    // The lookbehind keeps a match from starting inside another URL, which would make
    // repeated "http://" runs cost quadratic time.
    // Absolute URLs and bare paths ("/realms/x/auth?…") both lose their query and fragment.
    private static final Pattern URL_QUERY =
            Pattern.compile("(?<![\\w/:.])((?:https?://|/)[^\\s\"'<>?#]*+)[?#][^\\s\"'<>]*+");

    private static final Pattern JWT =
            Pattern.compile("eyJ[A-Za-z0-9_-]{5,}+\\.[A-Za-z0-9_-]{5,}+\\.[A-Za-z0-9_-]*+");

    // Any key name containing one of these, case-insensitively: client_secret, clientSecret,
    // subject_token, code_verifier, bindCredential, totp, SAMLResponse, …
    private static final String SECRET_WORDS =
            "secret|password|passwd|pwd|token|credential|assertion|code|otp|key|samlresponse|samlrequest"
                    + "|session_state|authorization|cookie";

    // key=value (query or log style) and "key":"value" (JSON style). Key-name parts are
    // bounded so long words can't make matching slow. All-caps names followed by a colon are
    // Keycloak event types ("CODE_TO_TOKEN_ERROR: invalid_code"), not credentials.
    private static final Pattern SECRET_PAIR = Pattern.compile(
            "(?i)((?<![\\w-])(?!(?-i:[A-Z][A-Z0-9_]++)\\s*:)[\\w-]{0,40}?(?:" + SECRET_WORDS
                    + ")[\\w-]{0,40}+\"?\\s*[=:]\\s*\"?)([^\\s\"&,;}]++)");

    // Keycloak credential representations: {"type":"password","value":"…"}.
    private static final Pattern JSON_VALUE = Pattern.compile("(\"value\"\\s*:\\s*\")[^\"]*+(\")");

    // Percent-encoded separators, decoded first so "code%3Dabc" is caught like "code=abc".
    private static final Pattern ENCODED = Pattern.compile("%(3[dDfF]|26|2[fF]|3[aA])");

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
        return scrub(text, MAX_LENGTH);
    }

    /**
     * Scrubs one piece of text, truncating it first.
     *
     * @param text text to clean, may be null
     * @param maxLength characters kept before scrubbing
     * @return the cleaned text, or null when the input was null
     */
    static String scrub(String text, int maxLength) {
        if (text == null || text.isEmpty()) {
            return text;
        }
        String s = text.length() > maxLength ? text.substring(0, maxLength) + "…" : text;
        s = ENCODED.matcher(s).replaceAll(m -> switch (m.group(1).toLowerCase()) {
            case "3d" -> "=";
            case "3f" -> "?";
            case "26" -> "&";
            case "2f" -> "/";
            default -> ":";
        });
        s = URL_QUERY.matcher(s).replaceAll("$1");
        s = JWT.matcher(s).replaceAll(REDACTED);
        s = BEARER.matcher(s).replaceAll("$1 " + REDACTED);
        s = SECRET_PAIR.matcher(s).replaceAll("$1" + REDACTED);
        s = JSON_VALUE.matcher(s).replaceAll("$1" + REDACTED + "$2");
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
