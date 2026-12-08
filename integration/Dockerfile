# Keycloak with the keycloak-sentry provider, for the integration test.
ARG KEYCLOAK_IMAGE=quay.io/keycloak/keycloak:26.8.1
FROM ${KEYCLOAK_IMAGE}
COPY --chown=keycloak target/keycloak-sentry-*.jar /opt/keycloak/providers/
