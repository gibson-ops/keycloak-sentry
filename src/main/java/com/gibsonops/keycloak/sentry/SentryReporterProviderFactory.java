package com.gibsonops.keycloak.sentry;

import io.sentry.Sentry;
import io.sentry.SentryEvent;
import io.sentry.protocol.SentryException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.logging.Level;
import java.util.logging.Logger;
import org.keycloak.Config;
import org.keycloak.common.Version;
import org.keycloak.events.Event;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventListenerProviderFactory;
import org.keycloak.events.admin.AdminEvent;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

/**
 * Starts the Sentry reporter when Keycloak boots.
 *
 * <p>Keycloak initializes every provider factory once at startup, so this is registered
 * as an event-listener factory purely to get a startup hook. It does not need to be
 * enabled on any realm: Keycloak's built-in {@code jboss-logging} listener already writes
 * failed-login events to the log, and the log handler picks them up from there.
 *
 * <p>Without {@code SENTRY_DSN} it does nothing. Nothing in here may stop Keycloak from
 * starting or shutting down promptly.
 */
public class SentryReporterProviderFactory implements EventListenerProviderFactory {

    public static final String PROVIDER_ID = "sentry-reporter";

    private static final org.jboss.logging.Logger LOG =
            org.jboss.logging.Logger.getLogger(SentryReporterProviderFactory.class);

    private static final EventListenerProvider NO_OP = new EventListenerProvider() {
        @Override
        public void onEvent(Event event) {
        }

        @Override
        public void onEvent(AdminEvent event, boolean includeRepresentation) {
        }

        @Override
        public void close() {
        }
    };

    private SentryReporterConfig config;
    private SentryLogHandler handler;

    @Override
    public void init(Config.Scope scope) {
        try {
            config = SentryReporterConfig.fromEnv(System.getenv());
        } catch (Throwable t) {
            config = SentryReporterConfig.disabled("could not read settings: " + t);
        }
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        try {
            for (String problem : config.problems()) {
                LOG.warnf("Sentry reporter: %s", problem);
            }
            if (!config.enabled()) {
                LOG.info("Sentry reporter is off (SENTRY_DSN not set)");
                return;
            }
            if (handler != null) {
                return;
            }
            Sentry.init(options -> {
                options.setDsn(config.dsn());
                options.setEnvironment(config.environment());
                options.setRelease(config.release());
                // Only what we set explicitly (event user fields), nothing collected implicitly.
                options.setSendDefaultPii(false);
                // No hostname lookup or classpath scan on a request thread.
                options.setAttachServerName(false);
                options.setSendModules(false);
                // Keycloak handles its own uncaught exceptions; don't install a global handler.
                options.setEnableUncaughtExceptionHandler(false);
                // Message events shouldn't carry a stack trace of the logging call itself.
                options.setAttachStacktrace(false);
                // Keep shutdown prompt even when Sentry is unreachable.
                options.setEnableShutdownHook(false);
                options.setShutdownTimeoutMillis(1000);
                options.setFlushTimeoutMillis(2000);
                options.setConnectionTimeoutMillis(5000);
                options.setReadTimeoutMillis(5000);
                options.setTag("service", "keycloak");
                options.setTag("keycloak.version", Version.VERSION);
                options.addInAppInclude("org.keycloak");
                options.setBeforeSend((event, hint) -> scrub(event));
            }, true);
            RateLimiter limiter = new RateLimiter(config.maxEventsPerMinute(), System::currentTimeMillis);
            handler = new SentryLogHandler(new SentryEventBuilder(config, limiter), config, Sentry::captureEvent);
            Logger.getLogger("").addHandler(handler);
            if (!Logger.getLogger(KeycloakEventLine.EVENTS_LOGGER).isLoggable(Level.WARNING)) {
                LOG.warn("Sentry reporter: the org.keycloak.events logger is below WARN, so failed logins won't be reported");
            }
            LOG.infof("Sentry reporter on: environment=%s, min level=%s, max events per issue per minute=%d, "
                            + "ignored loggers=%s, ignored event errors=%s",
                    config.environment(), config.minLevel(), config.maxEventsPerMinute(),
                    config.ignoredLoggerPrefixes(), config.ignoredEventErrors());
        } catch (Throwable t) {
            // A broken monitoring setup must never stop Keycloak from starting.
            LOG.errorf("Sentry reporter failed to start; Keycloak continues without it: %s", t.toString());
        }
    }

    /** Last line of defense: scrub every text field Sentry is about to send. */
    static SentryEvent scrub(SentryEvent event) {
        try {
            boolean eventTitle = event.getFingerprints() != null
                    && !event.getFingerprints().isEmpty()
                    && "keycloak-event".equals(event.getFingerprints().get(0));
            // Event titles ("CODE_TO_TOKEN_ERROR: invalid_code") are built from values the
            // parser validated against Keycloak's own shapes; scrubbing would mangle them.
            if (event.getMessage() != null && !eventTitle) {
                event.getMessage().setMessage(Scrubber.scrub(event.getMessage().getMessage()));
                event.getMessage().setFormatted(Scrubber.scrub(event.getMessage().getFormatted()));
            }
            if (event.getExceptions() != null) {
                for (SentryException exception : event.getExceptions()) {
                    exception.setValue(Scrubber.scrub(exception.getValue()));
                }
            }
            Map<String, Object> extras = event.getExtras();
            if (extras != null) {
                for (Map.Entry<String, Object> extra : extras.entrySet()) {
                    if (extra.getValue() instanceof String s) {
                        extra.setValue(Scrubber.scrub(s, Scrubber.MAX_SHORT_LENGTH));
                    }
                }
            }
            Map<String, String> tags = event.getTags();
            if (tags != null) {
                tags.replaceAll((k, v) -> Scrubber.scrub(v, Scrubber.MAX_SHORT_LENGTH));
            }
            List<String> fingerprints = event.getFingerprints();
            if (fingerprints != null) {
                List<String> clean = new ArrayList<>(fingerprints.size());
                for (String part : fingerprints) {
                    clean.add(Scrubber.scrub(part, Scrubber.MAX_SHORT_LENGTH));
                }
                event.setFingerprints(clean);
            }
            return event;
        } catch (Throwable t) {
            // If scrubbing fails, drop the event rather than send it unscrubbed.
            return null;
        }
    }

    @Override
    public EventListenerProvider create(KeycloakSession session) {
        return NO_OP;
    }

    @Override
    public void close() {
        try {
            if (handler != null) {
                Logger.getLogger("").removeHandler(handler);
                handler = null;
            }
            if (Sentry.isEnabled()) {
                Sentry.close();
            }
        } catch (Throwable ignored) {
            // Shutdown must continue.
        }
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }
}
