#!/usr/bin/env bash
set -u

# ==============================================================================
# Configuration
# ==============================================================================
DASH_URL="${DASH_URL:-http://127.0.0.1:8081}"
DASH_PASSWORD="${DASHBOARD_PASSWORD:?DASHBOARD_PASSWORD must be set}"
TUNNEL_NAME="${TUNNEL_NAME:-tunnel-dash}"
TARGET_URL="${TARGET_URL:-http://127.0.0.1:8081}"
TTL_SECONDS="${TTL_SECONDS:-43200}"
CHECK_INTERVAL_SEC="${CHECK_INTERVAL_SEC:-300}"

BRIDGE_HOST="${BRIDGE_HOST:-https://thebridge.boat.workers.dev}"
BRIDGE_PASSWORD="${BRIDGE_PASSWORD:-}"
MAX_AI_MESSAGES=3

STATE_DIR="/var/lib/tunnel-dash-watchdog"
CURRENT_URL_FILE="${STATE_DIR}/current_url.txt"
CHAT_ID_FILE="${STATE_DIR}/chat_id.txt"
COOKIE_JAR="$(mktemp /tmp/tunnel-dash-wd-XXXXXX.cookies)"

cleanup() {
  rm -f "$COOKIE_JAR"
}
trap cleanup EXIT

mkdir -p "$STATE_DIR"

# ==============================================================================
# Bridge REST API Helpers
# ==============================================================================
ensure_single_chat() {
  local chat_id chats_json exists resp

  if [[ -s "$CHAT_ID_FILE" ]]; then
    chat_id=$(tr -d '[:space:]' < "$CHAT_ID_FILE")
    chats_json=$(curl -sS -H "X-Auth: ${BRIDGE_PASSWORD}" "${BRIDGE_HOST}/api/chats") || return 1
    exists=$(printf '%s' "$chats_json" | jq -r --arg id "$chat_id" 'has($id)')
    if [[ "$exists" == "true" ]]; then
      printf '%s' "$chat_id"
      return 0
    fi
  fi

  chat_id="$(date +%s)000"
  resp=$(curl -sS -X POST \
    -H "X-Auth: ${BRIDGE_PASSWORD}" \
    -H "Content-Type: application/json" \
    -d "{\"id\":\"${chat_id}\"}" \
    "${BRIDGE_HOST}/api/chats") || return 1

  if [[ $(printf '%s' "$resp" | jq -r '.success // false') != "true" ]]; then
    echo "[dash-watchdog] Failed to create chat: $resp" >&2
    return 1
  fi

  printf '%s' "$chat_id" > "$CHAT_ID_FILE"
  printf '%s' "$chat_id"
}

prune_oldest_ai_messages() {
  local chat_id="$1"
  local chats_json old_ids msg_id
  chats_json=$(curl -sS -H "X-Auth: ${BRIDGE_PASSWORD}" "${BRIDGE_HOST}/api/chats") || return 1
  old_ids=$(printf '%s' "$chats_json" | jq -r --arg cid "$chat_id" --argjson max "$MAX_AI_MESSAGES" '
    (.[$cid].messages // [])
    | map(select(.role == "ai"))
    | sort_by(.timestamp // 0)
    | if length > $max then .[0:(length - $max)][] .id else empty end
  ')
  for msg_id in $old_ids; do
    curl -sS -X DELETE -H "X-Auth: ${BRIDGE_PASSWORD}" \
      "${BRIDGE_HOST}/api/chats/${chat_id}/messages/${msg_id}" >/dev/null || true
  done
}

post_tunnel_url_to_bridge() {
  local tunnel_url="$1"
  local chat_id msg_id rand_suffix timestamp text payload resp

  chat_id=$(ensure_single_chat) || return 1
  rand_suffix=$(tr -dc 'a-z0-9' </dev/urandom | head -c 9 || printf '%s' "$$")
  msg_id="msg_$(date +%s)000_${rand_suffix}"
  timestamp=$(date -u '+%Y-%m-%d %H:%M UTC')
  text="tunnel-dash: ${tunnel_url} (${timestamp})"

  payload=$(jq -n --arg id "$msg_id" --arg role "ai" --arg text "$text" '{id: $id, role: $role, text: $text}')
  resp=$(curl -sS -X POST \
    -H "X-Auth: ${BRIDGE_PASSWORD}" \
    -H "Content-Type: application/json" \
    -d "$payload" \
    "${BRIDGE_HOST}/api/chats/${chat_id}/messages") || return 1

  if [[ $(printf '%s' "$resp" | jq -r '.success // false') != "true" ]]; then
    echo "[dash-watchdog] Bridge rejected message: $resp" >&2
    return 1
  fi

  echo "[dash-watchdog] Posted to Bridge chat ${chat_id}: ${tunnel_url}"
  prune_oldest_ai_messages "$chat_id" || true
}

# ==============================================================================
# Dashboard API Helpers
# ==============================================================================
dash_login_and_csrf() {
  local html csrf
  curl -sS -c "$COOKIE_JAR" -b "$COOKIE_JAR" -X POST \
    -d "password=${DASH_PASSWORD}" \
    "${DASH_URL}/login" >/dev/null || return 1
  html=$(curl -sS -c "$COOKIE_JAR" -b "$COOKIE_JAR" "${DASH_URL}/") || return 1
  csrf=$(printf '%s' "$html" | grep -oE 'name="csrf-token" content="[^"]+"' | head -n1 | sed -E 's/.*content="([^"]+)"/\1/')
  if [[ -z "$csrf" ]]; then
    csrf=$(printf '%s' "$html" | grep -oE 'name="csrf_token" value="[^"]+"' | head -n1 | sed -E 's/.*value="([^"]+)"/\1/')
  fi
  [[ -n "$csrf" ]] || return 1
  printf '%s' "$csrf"
}

is_url_healthy() {
  local url="$1"
  local code
  [[ -n "$url" && "$url" != "null" ]] || return 1
  code=$(curl -s -o /dev/null -w "%{http_code}" --max-time 10 "${url}/healthz" || echo "000")
  [[ "$code" == "200" ]]
}

ensure_dashboard_tunnel() {
  local csrf tunnels_json row_id state pub_url new_expires resp new_url last_url

  csrf=$(dash_login_and_csrf) || {
    echo "[dash-watchdog] Dashboard not ready or login failed at ${DASH_URL}" >&2
    return 1
  }

  tunnels_json=$(curl -sS -b "$COOKIE_JAR" "${DASH_URL}/api/tunnels") || return 1
  row_id=$(printf '%s' "$tunnels_json" | jq -r --arg name "$TUNNEL_NAME" '.[] | select(.name == $name) | .id' | head -n1)

  if [[ -n "$row_id" ]]; then
    state=$(printf '%s' "$tunnels_json" | jq -r --arg id "$row_id" '.[] | select(.id == $id) | .actual_state')
    pub_url=$(printf '%s' "$tunnels_json" | jq -r --arg id "$row_id" '.[] | select(.id == $id) | .public_url // ""')
    if [[ "$state" == "running" ]] && is_url_healthy "$pub_url"; then
      # Extend TTL if needed so it doesn't expire
      new_expires=$(date -u -d "+${TTL_SECONDS} seconds" '+%Y-%m-%dT%H:%M:%SZ')
      curl -sS -b "$COOKIE_JAR" -X PATCH \
        -H "Content-Type: application/json" \
        -H "X-CSRF-Token: ${csrf}" \
        -d "{\"expires_at\":\"${new_expires}\"}" \
        "${DASH_URL}/api/tunnels/${row_id}" >/dev/null || true

      last_url=""
      [[ -s "$CURRENT_URL_FILE" ]] && last_url=$(cat "$CURRENT_URL_FILE")
      if [[ "$pub_url" != "$last_url" ]]; then
        printf '%s' "$pub_url" > "$CURRENT_URL_FILE"
        post_tunnel_url_to_bridge "$pub_url" || true
      fi
      return 0
    fi

    echo "[dash-watchdog] Tunnel ${TUNNEL_NAME} (${row_id}) unhealthy (state=${state}); restarting..."
    if [[ "$state" == "running" || "$state" == "starting" ]]; then
      curl -sS -b "$COOKIE_JAR" -X POST -H "X-CSRF-Token: ${csrf}" \
        "${DASH_URL}/api/tunnels/${row_id}/stop" >/dev/null || true
    fi
    new_expires=$(date -u -d "+${TTL_SECONDS} seconds" '+%Y-%m-%dT%H:%M:%SZ')
    curl -sS -b "$COOKIE_JAR" -X PATCH \
      -H "Content-Type: application/json" \
      -H "X-CSRF-Token: ${csrf}" \
      -d "{\"expires_at\":\"${new_expires}\"}" \
      "${DASH_URL}/api/tunnels/${row_id}" >/dev/null || true
    resp=$(curl -sS -b "$COOKIE_JAR" -X POST -H "X-CSRF-Token: ${csrf}" \
      "${DASH_URL}/api/tunnels/${row_id}/start") || return 1
  else
    echo "[dash-watchdog] Creating tunnel ${TUNNEL_NAME} -> ${TARGET_URL}..."
    resp=$(curl -sS -b "$COOKIE_JAR" -X POST \
      -H "Content-Type: application/json" \
      -H "X-CSRF-Token: ${csrf}" \
      -d "{\"name\":\"${TUNNEL_NAME}\",\"target_url\":\"${TARGET_URL}\",\"ttl_seconds\":${TTL_SECONDS}}" \
      "${DASH_URL}/api/tunnels") || return 1
  fi

  new_url=$(printf '%s' "$resp" | jq -r '.public_url // ""')
  if [[ -n "$new_url" && "$new_url" != "null" ]]; then
    printf '%s' "$new_url" > "$CURRENT_URL_FILE"
    echo "[dash-watchdog] Tunnel ready: ${new_url}"
    post_tunnel_url_to_bridge "$new_url" || true
    return 0
  fi

  echo "[dash-watchdog] Failed to obtain tunnel URL: $resp" >&2
  return 1
}

# ==============================================================================
# Main Loop
# ==============================================================================
sleep 3
while true; do
  ensure_dashboard_tunnel || true
  sleep "$CHECK_INTERVAL_SEC"
done
