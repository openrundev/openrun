#!/bin/sh
# DNS challenge script for test_dns_challenge.yaml: sets the TXT record in
# the test DNS server (tests/acmedns). Called by the OpenRun server as
#   dns_hook.sh present|cleanup <fqdn> <value>
# DNS_TEST_URL and DNS_HOOK_DIR come from https.dns_challenge_env
if [ "$#" -ne 3 ] || { [ "$1" != "present" ] && [ "$1" != "cleanup" ]; }; then
  echo "unexpected dns hook args: $*" >&2
  exit 2
fi
if [ "$OPENRUN_DNS_ACTION" != "$1" ] || [ "$OPENRUN_DNS_FQDN" != "$2" ] || [ "$OPENRUN_DNS_VALUE" != "$3" ]; then
  echo "OPENRUN_DNS_ env does not match the args" >&2
  exit 2
fi
# The server env must not be passed to the script
if [ -n "$OPENRUN_TEST_SERVER_ONLY" ]; then
  echo "server env was passed to the dns hook" >&2
  exit 2
fi
# The token is a secret template in the config, resolved by the server
case "$DNS_HOOK_TOKEN" in
  SENTINEL-*) ;;
  *) echo "DNS_HOOK_TOKEN is not the resolved secret" >&2; exit 2 ;;
esac
if [ -n "$DNS_HOOK_TOKEN_SRC" ]; then
  echo "server env was passed to the dns hook" >&2
  exit 2
fi
echo "$1 $2" >> "$DNS_HOOK_DIR/dns_hook_calls.log"
if [ -f "$DNS_HOOK_DIR/dns_hook_fail" ]; then
  # A failing script which prints its credential, which must not be logged
  echo "request failed, token was $DNS_HOOK_TOKEN"
  echo "error: unauthorized $DNS_HOOK_TOKEN" >&2
  exit 1
fi
exec curl -sS -f -o /dev/null -X POST "$DNS_TEST_URL/$1?fqdn=$2&value=$3"
