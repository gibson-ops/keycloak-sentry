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
| Failed user and admin events written by Keycloak's built-in `jboss-logging` event listener | `LOGIN_ERROR: user_not_found`, `IDENTITY_PROVIDER_LOGIN_ERROR: …`, `ADMIN_CREATE_USER: …` | Event type and error code |
| Errors with an exception | The exception | Stack trace (Sentry's default) |
| Other warnings and errors | The log message | Logger and message template, with IDs, numbers, emails and URLs normalized so values in the message don't split the issue |

Each issue sends at most `KC_SENTRY_MAX_EVENTS_PER_MINUTE` events per minute (default 10),
so a credential-stuffing run or a flood of bad requests can't burn the Sentry quota.

Each event is tagged with what's needed to triage it:

- `kc.realm`, `kc.client`, `kc.event_type`, `kc.error`;
- `kc.identity_provider`, taken from the event or, when the log line doesn't name one, from the
  request path (`/realms/{realm}/broker/{alias}/…`). That's how a SAML "RelayState was null"
  error still says which provider it came from;
- `http.path`, `logger`, `thread`, `keycloak.version`;
- the Sentry user (Keycloak user ID, username, IP) for events; see "Data sent" below.

Sending is asynchronous: the request thread only builds the event and queues it, and the
SDK drops events rather than wait if its queue is full. Any failure inside the extension
is swallowed, a bad setting is reported at startup and ignored, and shutdown waits at most
about a second for Sentry. Without `SENTRY_DSN` the extension does nothing.

## Data sent

Keycloak's event log lines carry more than is needed, some of it sensitive, so only an
allowlist is sent:

- **Sent:** event type, error, realm name, client ID, user ID, IP address, identity provider,
  auth method/type, grant type, and `redirect_uri` with its query string and fragment removed.
- **Never sent:** session IDs, authorization-session IDs, code and token IDs, names and
  emails from registration or profile events, free-text reasons, and the raw log line.
- **Usernames:** for a resolved account the username is sent. For a failed login that didn't
  resolve to an account (e.g. `user_not_found`), the typed username is sent only if it looks
  like an email address. Otherwise it's sent as a short hash (`unresolved:…`), because people
  sometimes type their password into the username field.
- **Everything else** (messages, exception values, tags, extras) passes through a scrubber
  before sending: URL query strings and fragments are removed, and JWTs, `Bearer`/`Basic`
  credentials and values of keys such as `password`, `client_secret`, `code`, `access_token`
  and `SAMLResponse` are redacted. If scrubbing fails, the event is dropped.
- **Sentry SDK defaults:** implicit PII collection, server-name lookup, the module list,
  thread dumps and the uncaught-exception handler are all off.

Sending usernames, user IDs and IPs to Sentry is intended: it's how you see who couldn't sign
in. Treat the Sentry project as holding personal data: restrict access, choose the data region
and retention deliberately, and keep Sentry's server-side scrubbing on as an extra layer.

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
| `KC_SENTRY_IGNORED_MESSAGE_PATTERN` | *(none)* | Regex matched against the first 2,000 characters of each message; matches are skipped. Keep it simple: it runs on every reported record |
| `KC_SENTRY_MAX_EVENTS_PER_MINUTE` | `10` | Events per issue per minute; `0` turns the limit off |

The default ignored logger is Keycloak's "Full scope allowed" warning, which is logged on
every token request for clients with that switch on. Over five days in one production
deployment it was about 90% of all Keycloak warnings.

Keycloak's `jboss-logging` event listener must stay enabled on the realm (it is by
default), with its error level at `warn` or above. It's what writes failed logins to the
log. If the `org.keycloak.events` logger is set below `WARN`, the extension logs a warning
at startup, since failed logins would then go unreported. The `sentry-reporter` event
listener this extension registers is only a startup hook and doesn't need to be enabled
anywhere. Keycloak logs a `KC-SERVICES0047` warning at boot about it being an internal SPI;
that's expected.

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
`KeycloakSessionUtil` and `HttpRequest` (request lookup), JBoss LogManager's `ExtHandler`,
and the event-line format written by `JBossLoggingEventListenerProvider`.

## License

Copyright 2026 Gibson Ops LLC. Licensed under the [Apache License, Version 2.0](LICENSE):
free to use, modify and redistribute, including commercially, provided the license and
copyright notice are kept.
