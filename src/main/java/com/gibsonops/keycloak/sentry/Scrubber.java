package com.gibsonops.keycloak.sentry;

import java.net.URI;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Removes secrets from text before it leaves Keycloak.
 *
 * <ul>
 *   <li>Any token containing {@code ?} or {@code #} loses everything from there on: URL and
 *       path query strings and fragments can carry authorization codes, tokens and
 *       action-token keys. Common percent-escapes are decoded first.</li>
 *   <li>JWT-shaped strings and {@code Bearer}/{@code Basic} credentials are redacted.</li>
 *   <li>{@code key=value}, {@code key: value} and {@code "key":"value"} pairs are redacted when
 *       the key names a credential. Key names are split into parts ({@code _}, {@code -},
 *       camelCase), so {@code client_secret}, {@code clientSecret}, {@code subject_token} and
 *       {@code code_verifier} match while {@code statusCode}, {@code keyId} and
 *       {@code Keycloak} don't. Quoted values are redacted whole, spaces and escapes included.</li>
 *   <li>{@code "value"} in credential JSON ({@code {"type":"password","value":"…"}}).</li>
 * </ul>
 *
 * <p>This is a safety net applied to every message, exception value, tag, extra and
 * fingerprint. The event builder also uses an allowlist, so most sensitive fields never get
 * this far. It can't recognize an opaque token in free text that has no key name beside it.
 *
 * <p>Every pattern is anchored or possessive, so the cost is linear in the input length.
 */
final class Scrubber {

    static final String REDACTED = "[redacted]";

    /** Messages longer than this are truncated before scrubbing. */
    static final int MAX_LENGTH = 8192;

    /** Tags, extras and fingerprints longer than this are truncated before scrubbing. */
    static final int MAX_SHORT_LENGTH = 1024;

    // Percent-encoded separators, decoded first so "code%3Dabc" is caught like "code=abc".
    private static final Pattern ENCODED = Pattern.compile("%(3[dDfF]|26|2[fF]|3[aA])");

    // A token (run of non-space, non-quote characters), from its first "?" or "#" on.
    // Anchored at the token start, so each token is scanned once.
    private static final Pattern TOKEN_QUERY = Pattern.compile("(?<![^\\s\"'<>])([^\\s\"'<>?#]*+)[?#][^\\s\"'<>]*+");

    private static final Pattern JWT =
            Pattern.compile("eyJ[A-Za-z0-9_-]{5,}+\\.[A-Za-z0-9_-]{5,}+\\.[A-Za-z0-9_-]*+");

    private static final Pattern BEARER = Pattern.compile("(?i)\\b(bearer|basic)\\s++[A-Za-z0-9._~+/=-]++");

    // [previous word and space] key ["] separator value, where value is a quoted string
    // (escapes and spaces included) or a bare run.
    private static final Pattern PAIR = Pattern.compile(
            "(?<![\\w-])(?:([A-Za-z]{1,20}+)\\s)?([A-Za-z][\\w-]{0,59}+)(\"?\\s*+[=:]\\s*+)"
                    + "(\"(?:[^\"\\\\]|\\\\.)*+\"|[^\\s\"&,;}]++)");

    /** Key-name parts that mark a credential. */
    private static final Set<String> SECRET_PARTS = Set.of(
            "password", "passwd", "pwd", "pass", "secret", "secrets", "token", "tokens", "credential",
            "credentials", "assertion", "code", "otp", "totp", "key", "apikey", "cookie", "authorization",
            "samlresponse", "samlrequest", "pin");

    /** Whole key names (parts joined, lowercase) that are diagnostics, not credentials. */
    private static final Set<String> SAFE_KEYS = Set.of(
            "statuscode", "errorcode", "exitcode", "responsecode", "httpcode", "codechallengemethod",
            "keyid", "kid", "keytype", "keyuse", "keysize", "keyalgorithm", "keystore", "keystoretype",
            "tokentype", "tokenendpoint", "tokenurl", "tokenexpiration", "tokenlifespan", "credentialtype",
            "passwordpolicy", "otppolicy", "otptype", "secretsize");

    // Keycloak event titles and admin event types: "CODE_TO_TOKEN_ERROR: invalid_code".
    // Not possessive: the run must give back "_ERROR". Keys are at most 60 characters.
    private static final Pattern EVENT_TYPE = Pattern.compile("[A-Z][A-Z0-9_]*_ERROR|ADMIN_[A-Z0-9_]+");

    private static final Pattern JSON_VALUE = Pattern.compile("(\"value\"\\s*+:\\s*+)\"(?:[^\"\\\\]|\\\\.)*+\"");

    private static final Pattern PART_SPLIT = Pattern.compile("[_-]+|(?<=[a-z0-9])(?=[A-Z])");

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
        s = ENCODED.matcher(s).replaceAll(m -> switch (m.group(1).toLowerCase(Locale.ROOT)) {
            case "3d" -> "=";
            case "3f" -> "?";
            case "26" -> "&";
            case "2f" -> "/";
            default -> ":";
        });
        s = TOKEN_QUERY.matcher(s).replaceAll("$1");
        s = JWT.matcher(s).replaceAll(REDACTED);
        s = BEARER.matcher(s).replaceAll("$1 " + REDACTED);
        s = redactPairs(s);
        s = JSON_VALUE.matcher(s).replaceAll("$1\"" + REDACTED + "\"");
        return s;
    }

    /** Redacts the value of each key/value pair whose key names a credential. */
    private static String redactPairs(String s) {
        Matcher m = PAIR.matcher(s);
        StringBuilder out = new StringBuilder(s.length());
        while (m.find()) {
            String previous = m.group(1);
            String key = m.group(2);
            String value = m.group(4);
            String replacement = m.group();
            if (isSecretKey(previous, key)) {
                String redacted = value.startsWith("\"") ? "\"" + REDACTED + "\"" : REDACTED;
                replacement = (previous == null ? "" : previous + " ") + key + m.group(3) + redacted;
            }
            m.appendReplacement(out, Matcher.quoteReplacement(replacement));
        }
        m.appendTail(out);
        return out.toString();
    }

    /**
     * Whether a key name marks a credential.
     *
     * @param previous the word before the key, if separated by one space ("status code"), or null
     * @param key the key name
     * @return true when the key's value should be redacted
     */
    static boolean isSecretKey(String previous, String key) {
        if (EVENT_TYPE.matcher(key).matches()) {
            return false;
        }
        StringBuilder joined = new StringBuilder();
        boolean secret = false;
        for (String part : PART_SPLIT.split(key)) {
            String p = part.toLowerCase(Locale.ROOT);
            joined.append(p);
            if (SECRET_PARTS.contains(p)) {
                secret = true;
            }
        }
        String whole = joined.toString();
        if ("sessionstate".equals(whole)) {
            return true;
        }
        if (!secret || SAFE_KEYS.contains(whole)) {
            return false;
        }
        // "status code: 502", "Error code: invalid_grant": the word before makes it a diagnostic.
        return previous == null || !SAFE_KEYS.contains(previous.toLowerCase(Locale.ROOT) + whole);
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
