#!/bin/bash
# Integration test: boots Keycloak with the provider, reports to a mock Sentry,
# triggers known failures, and checks what arrived and what didn't.
#
#   integration/run.sh [keycloak-image]     (run from the repo root after `mvn package`)
#
# Needs Docker and python3. Everything runs on a private network; nothing is published
# on the host. Container names carry a per-run suffix, so concurrent runs don't collide.
set -euo pipefail
cd "$(dirname "$0")/.."
IMAGE=${1:-quay.io/keycloak/keycloak:26.8.1}
RUN=kcsentry-it-$$
OUT=$(mktemp -d)
KC=http://$RUN-kc:8080

cleanup() {
  docker rm -f "$RUN-kc" "$RUN-mock" "$RUN-curl" >/dev/null 2>&1 || true
  docker network rm "$RUN" >/dev/null 2>&1 || true
  docker rmi "keycloak-sentry-it:$RUN" >/dev/null 2>&1 || true
  rm -rf "$OUT"
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; docker logs "$RUN-kc" 2>&1 | tail -40 >&2 || true; exit 1; }
# Keycloak's log, saved to a file first: `docker logs | grep -q` can fail under pipefail.
kc_log_has() { docker logs "$RUN-kc" > "$OUT/kc.log" 2>&1; grep -qF "$1" "$OUT/kc.log"; }

docker network create "$RUN" >/dev/null
docker run -d --name "$RUN-mock" --network "$RUN" -v "$OUT:/out" -v "$PWD/integration/mock_sentry.py:/mock.py:ro" \
  python:3.12-alpine python /mock.py >/dev/null
docker build -q --build-arg KEYCLOAK_IMAGE="$IMAGE" -f integration/Dockerfile -t "keycloak-sentry-it:$RUN" . >/dev/null
docker run -d --name "$RUN-kc" --network "$RUN" \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
  -e SENTRY_DSN="http://publickey@$RUN-mock:9000/1" -e SENTRY_ENVIRONMENT=integration \
  "keycloak-sentry-it:$RUN" start-dev >/dev/null
docker run -d --name "$RUN-curl" --network "$RUN" curlimages/curl:8.11.1 sleep infinity >/dev/null
c() { docker exec "$RUN-curl" curl -s "$@"; }
cf() { docker exec "$RUN-curl" curl -sf "$@" || fail "request failed: curl $*"; }

echo "waiting for Keycloak..."
ready=false
for _ in $(seq 1 90); do
  if [ "$(c -o /dev/null -w '%{http_code}' "$KC/realms/master")" = 200 ]; then ready=true; break; fi
  sleep 2
done
$ready || fail "Keycloak did not become ready"
kc_log_has "Sentry reporter on" || fail "reporter did not start"

token() { python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])'; }
ADMIN=$(cf "$KC/realms/master/protocol/openid-connect/token" -d grant_type=password -d client_id=admin-cli \
  -d username=admin -d password=admin | token)
AUTH="Authorization: Bearer $ADMIN"
# A SAML identity provider to receive an unsolicited response (no RelayState).
cf -o /dev/null -X POST -H "$AUTH" -H 'Content-Type: application/json' "$KC/admin/realms/master/identity-provider/instances" \
  -d '{"alias":"school-saml","providerId":"saml","enabled":true,"config":{"singleSignOnServiceUrl":"https://idp.example.invalid/sso"}}'
# A client with "Full scope allowed" on (unlike admin-cli, which Keycloak exempts from that warning).
cf -o /dev/null -X POST -H "$AUTH" -H 'Content-Type: application/json' "$KC/admin/realms/master/clients" \
  -d '{"clientId":"it-app","publicClient":true,"directAccessGrantsEnabled":true,"fullScopeAllowed":true,"redirectUris":["https://app.example.org/*"]}'

# 1. Unknown user with an email-shaped name -> LOGIN_ERROR user_not_found, username kept
c -o /dev/null "$KC/realms/master/protocol/openid-connect/token" -d grant_type=password -d client_id=it-app \
  -d username=nobody@example.org -d password=wrong
# 2. Unknown user whose "username" looks like a password -> username hashed
c -o /dev/null "$KC/realms/master/protocol/openid-connect/token" -d grant_type=password -d client_id=it-app \
  -d username='Hunter2-not-an-email!' -d password=wrong
# 3. Google-launcher style SAML post with no RelayState
saml=$(printf '%s' '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r1" Version="2.0" IssueInstant="2026-12-08T00:00:00Z"><saml:Issuer>https://idp.example.invalid</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:Response>' | base64 -w0)
c -o /dev/null -X POST "$KC/realms/master/broker/school-saml/endpoint" --data-urlencode "SAMLResponse=$saml"
# 4. Authorization request with a bad redirect URI carrying a secret-looking query -> invalid_redirect_uri
c -o /dev/null "$KC/realms/master/protocol/openid-connect/auth?client_id=it-app&response_type=code&redirect_uri=https%3A%2F%2Fevil.example.net%2Fcb%3Fcode%3DSECRET123"
# 5. A successful token request for it-app -> Keycloak logs the "Full scope allowed" warning, which must be ignored
cf -o /dev/null "$KC/realms/master/protocol/openid-connect/token" -d grant_type=password -d client_id=it-app \
  -d username=admin -d password=admin

kc_log_has "Full scope allowed" || fail "expected Keycloak to log the Full scope allowed warning"
# 6. Sentinel: sent last. Once it arrives, everything triggered before it has arrived too,
#    so the "never sent" checks below can't pass just because an event was still in flight.
c -o /dev/null "$KC/realms/master/protocol/openid-connect/token" -d grant_type=password -d client_id=it-app \
  -d username=sentinel@example.org -d password=wrong

echo "waiting for events..."
python3 - "$OUT/events.jsonl" <<'PY'
import json, os, sys, time

path = sys.argv[1]
deadline = time.time() + 45

def load():
    if not os.path.exists(path):
        return []
    return [json.loads(l) for l in open(path) if l.strip()]

def title(e):
    m = e.get("message") or {}
    return m.get("formatted") or m.get("message") or ""

def checks(events):
    blob = json.dumps(events)
    users = [(e.get("user") or {}).get("username") or "" for e in events]
    return {
        "user_not_found event": any(title(e) == "LOGIN_ERROR: user_not_found" for e in events),
        "email username kept": "nobody@example.org" in users,
        "password-like username hashed": any(u.startswith("unresolved:") for u in users) and "Hunter2" not in blob,
        "missing RelayState error": any("RelayState" in title(e) for e in events),
        "SAML error tagged with provider": any((e.get("tags") or {}).get("kc.identity_provider") == "school-saml" for e in events),
        "invalid_redirect_uri event": any("invalid_redirect_uri" in title(e) for e in events),
        "redirect URI query stripped": "SECRET123" not in blob,
        "no session or code IDs": "sessionId" not in blob and "code_id" not in blob,
        "no raw log line": "log_message" not in blob,
        "full-scope warning ignored": "Full scope allowed" not in blob,
    }

def sentinel_arrived(events):
    return any((e.get("user") or {}).get("username") == "sentinel@example.org" for e in events)

while True:
    events = load()
    result = checks(events)
    if sentinel_arrived(events) or time.time() > deadline:
        break
    time.sleep(2)

print("--- events received by mock Sentry:")
for e in events:
    print(f"- [{e.get('level')}] {title(e)} | idp={(e.get('tags') or {}).get('kc.identity_provider')} "
          f"| user={(e.get('user') or {}).get('username')}")
result["sentinel arrived (all earlier events delivered)"] = sentinel_arrived(events)
for name, ok in result.items():
    print(("PASS " if ok else "FAIL ") + name)
sys.exit(0 if all(result.values()) else 1)
PY
