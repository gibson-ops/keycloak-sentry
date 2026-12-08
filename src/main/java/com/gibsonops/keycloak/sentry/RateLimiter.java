package com.gibsonops.keycloak.sentry;

import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.LongSupplier;

/**
 * Caps how many events each issue (grouping key) may send per minute.
 *
 * <p>A credential-stuffing run or a flood of unauthenticated bad requests would otherwise
 * send one event per request, burning the Sentry quota and drowning real problems. Fixed
 * one-minute windows; the key map is cleared each window so it can't grow without bound.
 * There are also overall ceilings per minute, one per {@link Bucket}, so a flood of failed
 * logins or of caller-triggered warnings can't crowd out real errors.
 */
final class RateLimiter {

    /** Separate overall budgets. */
    enum Bucket {
        /** Keycloak event lines (failed logins, failed admin actions). */
        EVENTS,
        /** Other warnings. */
        WARNINGS,
        /** Errors and anything with an exception. */
        ERRORS
    }

    /** Upper bound on distinct keys tracked per budget within one window. */
    static final int MAX_KEYS = 2000;

    private final int perKeyPerMinute;
    private final int totalPerMinute;
    private final java.util.EnumMap<Bucket, AtomicInteger> totals = new java.util.EnumMap<>(Bucket.class);
    private final LongSupplier clockMillis;
    // One key map per budget, so filling one with distinct keys can't block the others.
    private final java.util.EnumMap<Bucket, ConcurrentHashMap<String, AtomicInteger>> counts =
            new java.util.EnumMap<>(Bucket.class);
    private volatile long window = -1;

    /**
     * @param perKeyPerMinute events allowed per key per minute; 0 or less disables the limit
     * @param clockMillis time source in epoch milliseconds
     */
    RateLimiter(int perKeyPerMinute, LongSupplier clockMillis) {
        this.perKeyPerMinute = perKeyPerMinute;
        // Each overall ceiling is ten issues' worth, at least 100 (saturating, no overflow).
        this.totalPerMinute = (int) Math.max(100L, Math.min(Integer.MAX_VALUE, perKeyPerMinute * 10L));
        this.clockMillis = clockMillis;
        for (Bucket bucket : Bucket.values()) {
            totals.put(bucket, new AtomicInteger());
            counts.put(bucket, new ConcurrentHashMap<>());
        }
    }

    /**
     * Records one event for a key.
     *
     * @param key grouping key
     * @param bucket overall budget the event counts against
     * @return true when the event may be sent
     */
    boolean tryAcquire(String key, Bucket bucket) {
        if (perKeyPerMinute <= 0) {
            return true;
        }
        long current = clockMillis.getAsLong() / 60_000L;
        if (current != window) {
            synchronized (this) {
                if (current != window) {
                    counts.values().forEach(ConcurrentHashMap::clear);
                    totals.values().forEach(t -> t.set(0));
                    window = current;
                }
            }
        }
        ConcurrentHashMap<String, AtomicInteger> keys = counts.get(bucket);
        if (keys.size() >= MAX_KEYS && !keys.containsKey(key)) {
            return false;
        }
        if (keys.computeIfAbsent(key, k -> new AtomicInteger()).incrementAndGet() > perKeyPerMinute) {
            return false;
        }
        return totals.get(bucket).incrementAndGet() <= totalPerMinute;
    }
}
