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
and at most ten times that overall (at least 100) in each of three budgets: failed-login
events, other warnings, and errors (including anything with an exception). So a
credential-stuffing run or a flood of bad requests can't burn the Sentry quota or crowd out
real errors. The limit is checked before an event
is assembled, so a rate-limited record costs little.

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
allowlist of event fields is sent:

- **Sent:** event type, error, realm name, client ID, user ID, IP address, identity provider,
  auth method/type, grant type, and `redirect_uri` with its query string and fragment removed.
- **Not sent as fields:** session IDs, authorization-session IDs, code and token IDs, names
  from registration or profile events, free-text reasons, and the raw log line.
- **Usernames** go in Sentry's user field:
  - For a resolved account, the username is sent.
  - For a failed login that didn't resolve to an account (e.g. `user_not_found`), the
    typed username is sent only if it looks like an email address. That includes the email
    someone typed on a failed registration.
  - Anything else becomes `unresolved:<hash>`, because people sometimes type their password
    into the username field. The hash is an HMAC with a random key that is generated at
    startup and never stored, so it can't be reversed by guessing; the same value gets the
    same hash only until Keycloak restarts.
- **Scrubbing:** messages, exception values, tags, extras and grouping keys pass through a
  scrubber before sending, and the event is dropped if scrubbing fails. The scrubber:
  - cuts a token at its first `?` or `#` when what follows looks like parameters or a path
    (contains `=`, `&` or `/`). That removes query strings and fragments from URLs and paths,
    after decoding `%3D`-style escapes, while leaving "issue #42" alone;
  - redacts JWTs and `Bearer`/`Basic` credentials;
  - redacts values whose key name marks a credential. Key names are split on `_`, `-` and
    camelCase. Long words (`password`, `passphrase`, `secret`, `token`, `credential`,
    `privatekey`, `apikey`, `cookie`, …) count anywhere in a part. Short ones (`code`, `key`,
    `otp`, `pin`, `pass`) only count as a whole part. So `clientSecret`, `accesstoken`,
    `subject_token` and `code_verifier` are caught, while diagnostics such as `statusCode`,
    `error code`, `keyId`, `keystore` and `token_type` are kept.
  - redacts quoted values whole (single or double quotes, spaces and escapes included), checks
    pairs nested inside other values (`config={clientSecret=…}`), and redacts `"value"` in
    credential JSON.
- **Limits:** the scrubber can't recognize an opaque token in free text that has no key name
  beside it (`password is X`, `<password>X</password>`), or a value after a diagnostic key such
  as `error code:`. Generic Keycloak warnings can also mention IDs, including session IDs, in their
  text. Treat the Sentry project as holding personal data: restrict access, choose the data
  region and retention deliberately, and keep Sentry's server-side scrubbing on as an extra layer.
- **Sentry SDK defaults:** implicit PII collection, server-name lookup, the module list,
  thread dumps and the uncaught-exception handler are all off.

Sending usernames, user IDs and IPs to Sentry is intended: it's how you see who couldn't sign in.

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
| `KC_SENTRY_MAX_EVENTS_PER_MINUTE` | `10` | Events per issue per minute; `0` turns all rate limiting off, including the overall ceilings |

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

Keep the listener's default quoting of values (don't set its `quotes` option to none). With
quoting, text a caller smuggles into a value such as `client_id` can't pose as another field;
without it, the parser can't tell the difference.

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
