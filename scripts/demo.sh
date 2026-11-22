#!/usr/bin/env bash
# End-to-end walkthrough of every grant type against a running server.
# Requires: curl, jq, openssl.   Usage: ./scripts/demo.sh [base_url]
set -euo pipefail

BASE="${1:-${BASE_URL:-http://localhost:4000}}"
TOKEN="$BASE/oauth2/token"
REDIRECT="http://localhost:3000/callback"

TE="urn:ietf:params:oauth:grant-type:token-exchange"
AT="urn:ietf:params:oauth:token-type:access_token"

step() { printf '\n\033[1;34m== %s ==\033[0m\n' "$*"; }
decode() { # print the payload of a JWT
  local p; p=$(cut -d. -f2 <<<"$1" | tr '_-' '/+')
  while (( ${#p} % 4 )); do p+="="; done
  base64 -d <<<"$p" 2>/dev/null | jq -c .
}

step "Discovery"
curl -fsS "$BASE/.well-known/openid-configuration" | jq '{issuer, grant_types_supported, code_challenge_methods_supported}'

step "1. client_credentials (machine-to-machine)"
CC=$(curl -fsS -u service-client:service-secret -d grant_type=client_credentials -d scope=api.read "$TOKEN")
SERVICE_AT=$(jq -r .access_token <<<"$CC")
decode "$SERVICE_AT"

step "2. authorization_code + PKCE (S256) for the public SPA client"
VERIFIER=$(openssl rand -base64 48 | tr -d '=+/\n' | cut -c1-64)
CHALLENGE=$(printf '%s' "$VERIFIER" | openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d '=\n')
echo "code_verifier=$VERIFIER"
echo "code_challenge=$CHALLENGE"
# Normally the browser shows the login page; here we post the form directly.
LOCATION=$(curl -fsS -o /dev/null -w '%{redirect_url}' "$BASE/oauth2/authorize" \
  --data-urlencode response_type=code --data-urlencode client_id=spa-client \
  --data-urlencode redirect_uri="$REDIRECT" --data-urlencode "scope=openid profile email offline_access api.read" \
  --data-urlencode state=demo-state --data-urlencode nonce=demo-nonce \
  --data-urlencode code_challenge="$CHALLENGE" --data-urlencode code_challenge_method=S256 \
  --data-urlencode username=alice --data-urlencode password=password123 --data-urlencode action=approve)
echo "redirected to: $LOCATION"
CODE=$(sed -E 's/.*[?&]code=([^&]+).*/\1/' <<<"$LOCATION")
AC=$(curl -fsS "$TOKEN" -d grant_type=authorization_code -d client_id=spa-client \
  --data-urlencode code="$CODE" --data-urlencode redirect_uri="$REDIRECT" --data-urlencode code_verifier="$VERIFIER")
jq '{token_type, expires_in, scope, has_refresh: (.refresh_token != null), has_id_token: (.id_token != null)}' <<<"$AC"
decode "$(jq -r .id_token <<<"$AC")"

step "3. refresh_token rotation"
RT=$(jq -r .refresh_token <<<"$AC")
R1=$(curl -fsS "$TOKEN" -d grant_type=refresh_token -d client_id=spa-client --data-urlencode refresh_token="$RT")
echo "new refresh token issued: $(jq -r '.refresh_token != null' <<<"$R1")"
echo "replaying the old refresh token (reuse detection):"
curl -sS "$TOKEN" -d grant_type=refresh_token -d client_id=spa-client --data-urlencode refresh_token="$RT" | jq -c .

step "4. password grant (legacy)"
PW=$(curl -fsS -u legacy-client:legacy-secret "$TOKEN" -d grant_type=password -d username=bob -d password=password123 \
  --data-urlencode "scope=openid api.read")
decode "$(jq -r .access_token <<<"$PW")"

step "5. device authorization grant"
DA=$(curl -fsS "$BASE/oauth2/device_authorization" -d client_id=cli-client --data-urlencode "scope=openid profile offline_access")
jq '{user_code, verification_uri, verification_uri_complete, interval}' <<<"$DA"
DEVICE_CODE=$(jq -r .device_code <<<"$DA"); USER_CODE=$(jq -r .user_code <<<"$DA")
echo "polling before approval:"
curl -sS "$TOKEN" -d grant_type=urn:ietf:params:oauth:grant-type:device_code -d client_id=cli-client \
  --data-urlencode device_code="$DEVICE_CODE" | jq -c .
echo "user approves $USER_CODE at /device ..."
curl -fsS -o /dev/null "$BASE/device" --data-urlencode user_code="$USER_CODE" -d username=alice -d password=password123 -d action=approve
sleep "$(jq -r .interval <<<"$DA")"
DT=$(curl -fsS "$TOKEN" -d grant_type=urn:ietf:params:oauth:grant-type:device_code -d client_id=cli-client \
  --data-urlencode device_code="$DEVICE_CODE")
decode "$(jq -r .access_token <<<"$DT")"

USER_AT=$(jq -r .access_token <<<"$AC")

step "6a. token exchange (RFC 8693) - impersonation"
IMP=$(curl -fsS -u service-client:service-secret "$TOKEN" -d grant_type=$TE \
  --data-urlencode subject_token="$USER_AT" -d subject_token_type=$AT -d audience=downstream-api -d scope=api.read)
jq '{issued_token_type, token_type, scope}' <<<"$IMP"
decode "$(jq -r .access_token <<<"$IMP")"

step "6b. token exchange (RFC 8693) - delegation (act claim)"
DEL=$(curl -fsS -u service-client:service-secret "$TOKEN" -d grant_type=$TE \
  --data-urlencode subject_token="$USER_AT" -d subject_token_type=$AT \
  --data-urlencode actor_token="$SERVICE_AT" -d actor_token_type=$AT -d audience=orders-api)
decode "$(jq -r .access_token <<<"$DEL")"

step "7. on-behalf-of (jwt-bearer, requested_token_use=on_behalf_of)"
# The user's token must be addressed to the middle tier (service-client).
MID=$(curl -fsS -u legacy-client:legacy-secret "$TOKEN" -d grant_type=password -d username=alice -d password=password123 \
  -d scope=api.read -d audience=service-client | jq -r .access_token)
OBO=$(curl -fsS -u service-client:service-secret "$TOKEN" -d grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer \
  -d requested_token_use=on_behalf_of --data-urlencode assertion="$MID" -d scope=downstream.read -d audience=downstream-api)
decode "$(jq -r .access_token <<<"$OBO")"

step "8. introspection + revocation"
curl -fsS -u service-client:service-secret "$BASE/oauth2/introspect" --data-urlencode token="$SERVICE_AT" | jq -c '{active, sub, scope}'
curl -fsS -u service-client:service-secret "$BASE/oauth2/revoke" --data-urlencode token="$SERVICE_AT"
echo "after revoke:"
curl -fsS -u service-client:service-secret "$BASE/oauth2/introspect" --data-urlencode token="$SERVICE_AT" | jq -c .

step "9. userinfo"
curl -fsS -H "Authorization: Bearer $USER_AT" "$BASE/userinfo" | jq -c .

printf '\n\033[1;32mAll flows completed.\033[0m\n'
