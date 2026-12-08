# keycloak-sentry

A Keycloak extension that reports Keycloak's warnings, errors and failed-login events
to [Sentry](https://sentry.io) as grouped issues, so sign-in problems surface without
anyone having to report them.

Built for Keycloak 26.8 (Quarkus distribution).

## What gets reported

The extension attaches a handler to Keycloak's logging at startup. Every record at
`WARN` or above becomes a Sentry event, grouped so each kind of failure is one issue:

| Source | Sentry issue title | Grouped by |
|---|---|---|
| Failed-login events written by Keycloak's built-in `jboss-logging` event listener | `LOGIN_ERROR: user_not_found`, `IDENTITY_PROVIDER_LOGIN_ERROR: …` | Event type and error code |
| Errors with an exception | The exception | Stack trace (Sentry's default) |
| Other warnings and errors | The log message | Logger and message template, so IDs and emails in the message don't split the issue |

Each event is tagged with what's needed to triage it:

- `kc.realm`, `kc.client`, `kc.event_type`, `kc.error`;
- `kc.identity_provider`, taken from the event or, when the log line doesn't name one, from the
  request path (`/realms/{realm}/broker/{alias}/…`). That's how a SAML "RelayState was null"
  error still says which provider it came from;
- `http.path`, `logger`, `thread`, `keycloak.version`;
- the Sentry user (Keycloak user ID, username or email, IP) for login events.

Sending is asynchronous, so a login request never waits on Sentry, and any failure inside
the extension is swallowed. Without `SENTRY_DSN` the extension does nothing.

## Configuration

All through environment variables on the Keycloak container:

| Variable | Default | Meaning |
|---|---|---|
| `SENTRY_DSN` | *(unset: extension off)* | Sentry project DSN |
| `SENTRY_ENVIRONMENT` | *(none)* | Sentry environment, e.g. `production` |
| `SENTRY_RELEASE` | *(none)* | Sentry release name |
| `KC_SENTRY_MIN_LEVEL` | `WARN` | `WARN` or `ERROR` |
| `KC_SENTRY_IGNORED_LOGGERS` | `org.keycloak.protocol.oidc.endpoints.TokenEndpoint.full-scope-allowed` | Comma-separated logger-name prefixes to skip. Setting it replaces the default |
| `KC_SENTRY_IGNORED_EVENT_ERRORS` | *(none)* | Comma-separated event error codes to skip, e.g. `invalid_user_credentials` |
| `KC_SENTRY_IGNORED_MESSAGE_PATTERN` | *(none)* | Regex; matching log messages are skipped |

The default ignored logger is Keycloak's "Full scope allowed" warning, which is logged on
every token request for clients with that switch on. Over five days in one production
deployment it was about 90% of all Keycloak warnings.

Keycloak's `jboss-logging` event listener must stay enabled on the realm (it is by
default). It's what writes failed logins to the log. The `sentry-reporter` event listener
this extension registers is only a startup hook and doesn't need to be enabled anywhere.

**Privacy:** login events include the username (often an email address) and IP address,
and both are sent to Sentry. That's the point: knowing who couldn't sign in. Sentry's
implicit PII collection stays off.

## Installation

Add the JAR to Keycloak's `providers/` directory before `kc.sh build`:

```dockerfile
FROM quay.io/keycloak/keycloak:26.8.1 AS builder
COPY keycloak-sentry-*.jar /opt/keycloak/providers/
RUN /opt/keycloak/bin/kc.sh build
```

The Sentry SDK is bundled and relocated to `com.gibsonops.keycloak.sentry.shaded.io.sentry`,
so it can't clash with anything else on Keycloak's classpath.

## Building and testing

Requires JDK 21 and Maven.

```bash
mvn verify                  # unit tests + shaded JAR in target/
integration/run.sh          # boots Keycloak 26.8.1 with the JAR, triggers failures, checks a mock Sentry
integration/run.sh <image>  # same against another Keycloak image
```

The integration test runs entirely on a private Docker network against
`integration/mock_sentry.py`, a stand-in for Sentry's ingest endpoint. Nothing is sent to
a real Sentry.

## Upgrading Keycloak

`keycloak.version` and `jboss-logmanager.version` in `pom.xml` should match the deployed
Keycloak (the LogManager version is in the image's `lib/lib/boot/`). After bumping, run
both test suites. The parts that touch Keycloak internals are small:
`KeycloakSessionUtil` (request lookup) and the event-line format.

## License

Copyright 2026 Gibson Ops LLC. Licensed under the [Apache License, Version 2.0](LICENSE):
free to use, modify and redistribute, including commercially, provided the license and
copyright notice are kept.
