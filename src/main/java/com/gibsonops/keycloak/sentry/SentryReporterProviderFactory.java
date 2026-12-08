package com.gibsonops.keycloak.sentry;

import io.sentry.Sentry;
import java.util.logging.Logger;
import org.jboss.logging.Logger.Level;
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
 * <p>Keycloak initializes every provider factory at startup, so this is registered as an
 * event-listener factory purely to get a startup hook. It does not need to be enabled on
 * any realm: Keycloak's built-in {@code jboss-logging} listener already writes failed-login
 * events to the log, and the log handler picks them up from there.
 *
 * <p>Without {@code SENTRY_DSN} it does nothing.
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
        config = SentryReporterConfig.fromEnv(System.getenv());
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        if (!config.enabled()) {
            LOG.log(Level.INFO, "Sentry reporter is off (SENTRY_DSN not set)");
            return;
        }
        try {
            Sentry.init(options -> {
                options.setDsn(config.dsn());
                options.setEnvironment(config.environment());
                options.setRelease(config.release());
                // Only what we set explicitly (event user fields), nothing collected implicitly.
                options.setSendDefaultPii(false);
                // Keycloak handles its own uncaught exceptions; don't install a global handler.
                options.setEnableUncaughtExceptionHandler(false);
                // Message events shouldn't carry a stack trace of the logging call itself.
                options.setAttachStacktrace(false);
                options.setTag("service", "keycloak");
                options.setTag("keycloak.version", Version.VERSION);
                options.addInAppInclude("org.keycloak");
            });
            handler = new SentryLogHandler(new SentryEventBuilder(config), config);
            Logger.getLogger("").addHandler(handler);
            LOG.infof("Sentry reporter on: environment=%s, min level=%s, ignored loggers=%s, ignored event errors=%s",
                    config.environment(), config.minLevel(), config.ignoredLoggerPrefixes(), config.ignoredEventErrors());
        } catch (Throwable t) {
            // A broken monitoring setup must never stop Keycloak from starting.
            LOG.errorf(t, "Sentry reporter failed to start; Keycloak continues without it");
        }
    }

    @Override
    public EventListenerProvider create(KeycloakSession session) {
        return NO_OP;
    }

    @Override
    public void close() {
        if (handler != null) {
            Logger.getLogger("").removeHandler(handler);
            handler = null;
        }
        if (Sentry.isEnabled()) {
            Sentry.close();
        }
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }
}
