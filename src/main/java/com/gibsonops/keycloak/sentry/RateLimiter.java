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
 */
final class RateLimiter {

    /** Upper bound on distinct keys tracked within one window. */
    static final int MAX_KEYS = 2000;

    private final int perKeyPerMinute;
    private final LongSupplier clockMillis;
    private final ConcurrentHashMap<String, AtomicInteger> counts = new ConcurrentHashMap<>();
    private volatile long window = -1;

    /**
     * @param perKeyPerMinute events allowed per key per minute; 0 or less disables the limit
     * @param clockMillis time source in epoch milliseconds
     */
    RateLimiter(int perKeyPerMinute, LongSupplier clockMillis) {
        this.perKeyPerMinute = perKeyPerMinute;
        this.clockMillis = clockMillis;
    }

    /**
     * Records one event for a key.
     *
     * @param key grouping key
     * @return true when the event may be sent
     */
    boolean tryAcquire(String key) {
        if (perKeyPerMinute <= 0) {
            return true;
        }
        long current = clockMillis.getAsLong() / 60_000L;
        if (current != window) {
            synchronized (this) {
                if (current != window) {
                    counts.clear();
                    window = current;
                }
            }
        }
        if (counts.size() >= MAX_KEYS && !counts.containsKey(key)) {
            return false;
        }
        return counts.computeIfAbsent(key, k -> new AtomicInteger()).incrementAndGet() <= perKeyPerMinute;
    }
}
