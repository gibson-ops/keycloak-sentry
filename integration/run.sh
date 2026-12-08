#!/bin/bash
# Integration test: boots Keycloak with the provider, reports to a mock Sentry,
# triggers known failures, and checks what arrived.
#
#   integration/run.sh [keycloak-image]     (run from the repo root after `mvn package`)
#
# Needs Docker. Everything runs on a private network; nothing is published on the host.
set -euo pipefail
cd "$(dirname "$0")/.."
IMAGE=${1:-quay.io/keycloak/keycloak:26.8.1}
NET=kcsentry-it
OUT=$(mktemp -d)
chmod 777 "$OUT"
cleanup() { docker rm -f kcsentry-kc kcsentry-mock kcsentry-curl >/dev/null 2>&1 || true; docker network rm $NET >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup
docker network create $NET >/dev/null

docker run -d --name kcsentry-mock --network $NET -v "$OUT:/out" -v "$PWD/integration/mock_sentry.py:/mock.py:ro" \
  python:3.12-alpine python /mock.py >/dev/null
docker build -q --build-arg KEYCLOAK_IMAGE="$IMAGE" -f integration/Dockerfile -t keycloak-sentry-it . >/dev/null
docker run -d --name kcsentry-kc --network $NET \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
  -e SENTRY_DSN=http://publickey@kcsentry-mock:9000/1 -e SENTRY_ENVIRONMENT=integration \
  keycloak-sentry-it start-dev >/dev/null
docker run -d --name kcsentry-curl --network $NET curlimages/curl:8.11.1 sleep infinity >/dev/null
C="docker exec kcsentry-curl curl -s"
KC=http://kcsentry-kc:8080

echo "waiting for Keycloak..."
for _ in $(seq 1 90); do $C -o /dev/null -w '%{http_code}' $KC/realms/master | grep -q 200 && break; sleep 2; done
docker logs kcsentry-kc 2>&1 | grep -E "Sentry reporter" || { echo "FAIL: reporter did not start"; docker logs kcsentry-kc | tail -40; exit 1; }

TOKEN=$($C $KC/realms/master/protocol/openid-connect/token -d grant_type=password -d client_id=admin-cli \
  -d username=admin -d password=admin | sed -E 's/.*"access_token":"([^"]+)".*/\1/')
AUTH="Authorization: Bearer $TOKEN"
# A SAML identity provider to receive an unsolicited response (no RelayState).
$C -o /dev/null -X POST -H "$AUTH" -H 'Content-Type: application/json' $KC/admin/realms/master/identity-provider/instances \
  -d '{"alias":"school-saml","providerId":"saml","enabled":true,"config":{"singleSignOnServiceUrl":"https://idp.example.invalid/sso","nameIDPolicyFormat":"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"}}'

# 1. Failed password login for an unknown user -> LOGIN_ERROR user_not_found
$C -o /dev/null $KC/realms/master/protocol/openid-connect/token -d grant_type=password -d client_id=admin-cli \
  -d username=nobody@example.org -d password=wrong
# 2. Google-launcher style SAML post with no RelayState -> SAMLEndpoint error + LOGIN_ERROR invalid_saml_response
$C -o /dev/null -X POST $KC/realms/master/broker/school-saml/endpoint \
  --data-urlencode "SAMLResponse=$(printf '%s' '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r1" Version="2.0" IssueInstant="2026-12-08T00:00:00Z" Destination="http://kcsentry-kc:8080/realms/master/broker/school-saml/endpoint"><saml:Issuer>https://idp.example.invalid</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:Response>' | base64 -w0)"
# 3. Admin token requests above also log the "Full scope allowed" warning, which must be ignored.

sleep 8
echo "--- events received by mock Sentry:"
python3 - "$OUT/events.jsonl" <<'PY'
import json, sys
events = [json.loads(l) for l in open(sys.argv[1])] if __import__("os").path.exists(sys.argv[1]) else []
for e in events:
    msg = (e.get("message") or {}).get("formatted") or (e.get("message") or {}).get("message") or e.get("logentry", {}).get("message")
    print(f"- [{e.get('level')}] {msg} | fingerprint={e.get('fingerprint')} | idp={e.get('tags',{}).get('kc.identity_provider')} "
          f"| user={(e.get('user') or {}).get('username')} | env={e.get('environment')}")
titles = json.dumps(events)
checks = {
    "user_not_found event": "LOGIN_ERROR: user_not_found" in titles,
    "invalid_saml_response event": "invalid_saml_response" in titles,
    "missing RelayState error": "RelayState" in titles,
    "SAML error tagged with provider": any((e.get("tags") or {}).get("kc.identity_provider") == "school-saml" for e in events),
    "full-scope warning ignored": "Full scope allowed" not in titles,
}
for k, ok in checks.items():
    print(("PASS " if ok else "FAIL ") + k)
sys.exit(0 if all(checks.values()) else 1)
PY
