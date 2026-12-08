#!/usr/bin/env bash
# Example: run the Mode B gateway from the Docker image.
#
#   docker build -t s4logs .
#   S4LOGS_BUCKET=my-bucket S4LOGS_ACCOUNT=123456789012 ./scripts/run-gateway-docker.sh
#
# The gateway requires SigV4 on any non-loopback listener (the container
# listens on 0.0.0.0:8080). Pass the client key pair via
# S4LOGS_AUTH_ACCESS_KEY / S4LOGS_AUTH_SECRET; if unset, this script
# reuses ~/.s4logs-gateway-client.env (override: S4LOGS_AUTH_FILE) or
# generates a random pair into that file (mode 0600) and prints the path.
# The port is published on host loopback only; set S4LOGS_PUBLISH (e.g.
# 0.0.0.0:8080) to expose it further.
#
# Then point any CloudWatch Logs client at it, signing with that key pair:
#   source ~/.s4logs-gateway-client.env   # (or your S4LOGS_AUTH_FILE)
#   export AWS_ACCESS_KEY_ID=$S4LOGS_AUTH_ACCESS_KEY AWS_SECRET_ACCESS_KEY=$S4LOGS_AUTH_SECRET
#   aws logs create-log-group  --endpoint-url http://localhost:8080 --log-group-name /demo
#   aws logs create-log-stream --endpoint-url http://localhost:8080 --log-group-name /demo --log-stream-name s1
#   aws logs put-log-events    --endpoint-url http://localhost:8080 --log-group-name /demo \
#     --log-stream-name s1 --log-events timestamp=$(date +%s000),message=hello
#
# AWS credentials/region for the gateway's own S3/CloudWatch access come
# from the standard env chain; for LocalStack add
#   -e AWS_ENDPOINT_URL=http://host.docker.internal:4566
set -euo pipefail

: "${S4LOGS_BUCKET:?set S4LOGS_BUCKET (S3 bucket for the s4logs layout)}"
: "${S4LOGS_ACCOUNT:?set S4LOGS_ACCOUNT (account partition label)}"

creds_file="${S4LOGS_AUTH_FILE:-${HOME}/.s4logs-gateway-client.env}"
if [[ ( -z "${S4LOGS_AUTH_ACCESS_KEY:-}" || -z "${S4LOGS_AUTH_SECRET:-}" ) && -f "$creds_file" ]]; then
  # GNU stat (-c) on Linux, BSD stat (-f) on macOS.
  if mode="$(stat -c '%a' "$creds_file" 2>/dev/null)"; then
    owner="$(stat -c '%u' "$creds_file")"
  else
    mode="$(stat -f '%Lp' "$creds_file")"
    owner="$(stat -f '%u' "$creds_file")"
  fi
  if [[ "$owner" != "$(id -u)" || $(( 8#$mode & 8#077 )) -ne 0 ]]; then
    echo "refusing to use $creds_file: must be owned by you with mode 0600 (is $mode)" >&2
    exit 1
  fi
  # shellcheck disable=SC1090
  source "$creds_file"
  echo "using gateway client credentials from $creds_file" >&2
fi
if [[ -z "${S4LOGS_AUTH_ACCESS_KEY:-}" || -z "${S4LOGS_AUTH_SECRET:-}" ]]; then
  S4LOGS_AUTH_ACCESS_KEY="S4LOGS$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n' | tr 'a-f' 'A-F')"
  S4LOGS_AUTH_SECRET="$(od -An -N30 -tx1 /dev/urandom | tr -d ' \n')"
  # Write a fresh 0600 file and rename it into place, so an existing file's
  # (possibly wider) mode is never reused for the new secret.
  tmp_file="$(umask 077 && mktemp "${creds_file}.XXXXXX")"
  printf 'S4LOGS_AUTH_ACCESS_KEY=%s\nS4LOGS_AUTH_SECRET=%s\n' \
    "$S4LOGS_AUTH_ACCESS_KEY" "$S4LOGS_AUTH_SECRET" > "$tmp_file"
  chmod 0600 "$tmp_file"
  mv -f "$tmp_file" "$creds_file"
  echo "generated gateway client credentials -> $creds_file (mode 0600)" >&2
  echo "clients: source $creds_file, then sign with that key pair" >&2
fi
export S4LOGS_AUTH_ACCESS_KEY S4LOGS_AUTH_SECRET

exec docker run --rm -p "${S4LOGS_PUBLISH:-127.0.0.1:8080}:8080" \
  -e S4LOGS_BUCKET \
  -e S4LOGS_ACCOUNT \
  -e S4LOGS_PREFIX \
  -e S4LOGS_AUTH_ACCESS_KEY \
  -e S4LOGS_AUTH_SECRET \
  -e AWS_REGION \
  -e AWS_ENDPOINT_URL \
  -e AWS_ACCESS_KEY_ID \
  -e AWS_SECRET_ACCESS_KEY \
  -e AWS_SESSION_TOKEN \
  s4logs serve --listen 0.0.0.0:8080 --log-format json "$@"
