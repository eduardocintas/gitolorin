#!/usr/bin/env bash
set -euo pipefail

# Arranca gitOlorin en primer plano (sin tray ni segundo plano).
# Si detecta Tailscale activo, enlaza en su IP y muestra el enlace corto de MagicDNS;
# en caso contrario, enlaza en localhost (127.0.0.1).
# Pulsa Ctrl+C para detener el servidor y liberar los recursos inmediatamente.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT="${PORT:-9418}"

# Localizar binario de gitolorin
if [[ -n "${GITOLORIN_BIN:-}" && -x "${GITOLORIN_BIN}" ]]; then
  BIN="$GITOLORIN_BIN"
elif [[ -x "$SCRIPT_DIR/target/release/gitolorin" ]]; then
  BIN="$SCRIPT_DIR/target/release/gitolorin"
elif command -v gitolorin >/dev/null 2>&1; then
  BIN="$(command -v gitolorin)"
elif [[ -x "$HOME/.local/bin/gitolorin" ]]; then
  BIN="$HOME/.local/bin/gitolorin"
else
  echo "❌ No se encontró el binario 'gitolorin'. Compílalo primero con: cargo build --release" >&2
  exit 1
fi

# Detectar CLI de Tailscale activo (macOS app bundle primero, luego PATH)
TAILSCALE_CANDIDATES=()
if [[ -x "/Applications/Tailscale.app/Contents/MacOS/Tailscale" ]]; then
  TAILSCALE_CANDIDATES+=("/Applications/Tailscale.app/Contents/MacOS/Tailscale")
fi
if command -v tailscale >/dev/null 2>&1; then
  _ts_in_path="$(command -v tailscale)"
  if [[ "$_ts_in_path" != "/Applications/Tailscale.app/Contents/MacOS/Tailscale" ]]; then
    TAILSCALE_CANDIDATES+=("$_ts_in_path")
  fi
fi

TAILSCALE_BIN=""
TS_IP=""
for _cand in ${TAILSCALE_CANDIDATES[@]+"${TAILSCALE_CANDIDATES[@]}"}; do
  _ip="$("$_cand" ip -4 2>/dev/null | head -n1 | tr -d '[:space:]' || true)"
  if [[ "$_ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    TAILSCALE_BIN="$_cand"
    TS_IP="$_ip"
    break
  fi
done

ALLOW_ARGS=()
TS_FQDN=""
TS_SHORT=""

if [[ -n "$TS_IP" ]]; then
  _ts_json="$("$TAILSCALE_BIN" status --self --json 2>/dev/null || true)"
  if [[ -n "$_ts_json" ]]; then
    if command -v jq >/dev/null 2>&1; then
      TS_FQDN="$(printf '%s' "$_ts_json" | jq -r '.Self.DNSName // empty' 2>/dev/null || true)"
    elif command -v python3 >/dev/null 2>&1; then
      TS_FQDN="$(printf '%s' "$_ts_json" | python3 -c 'import json,sys; d=json.load(sys.stdin); print((d.get("Self") or {}).get("DNSName",""))' 2>/dev/null || true)"
    else
      TS_FQDN="$(printf '%s\n' "$_ts_json" | sed -n 's/.*"DNSName"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1 || true)"
    fi
    TS_FQDN="${TS_FQDN%.}"
  fi

  if [[ -n "$TS_FQDN" ]]; then
    TS_SHORT="${TS_FQDN%%.*}"
  else
    TS_SHORT="$(hostname -s 2>/dev/null || hostname)"
  fi

  if [[ -n "${ALLOW_HOST:-}" ]]; then
    TS_SHORT="$ALLOW_HOST"
  fi

  BIND_ADDR="${BIND_ADDR:-$TS_IP}"
  ALLOW_ARGS+=(--allow-host "$TS_SHORT")
  if [[ -n "$TS_FQDN" && "$TS_FQDN" != "$TS_SHORT" ]]; then
    ALLOW_ARGS+=(--allow-host "$TS_FQDN")
  fi
  if [[ "$TS_IP" != "$BIND_ADDR" ]]; then
    ALLOW_ARGS+=(--allow-host "$TS_IP")
  fi
else
  BIND_ADDR="${BIND_ADDR:-127.0.0.1}"
  if [[ -n "${ALLOW_HOST:-}" ]]; then
    ALLOW_ARGS+=(--allow-host "$ALLOW_HOST")
  fi
fi

if [[ -n "${EXTRA_ALLOW_HOSTS:-}" ]]; then
  IFS=',' read -ra _extra <<< "$EXTRA_ALLOW_HOSTS"
  for h in "${_extra[@]}"; do
    h="${h// /}"
    [[ -n "$h" ]] && ALLOW_ARGS+=(--allow-host "$h")
  done
fi

echo "🧙‍♂️ Iniciando gitOlorin Web UI en primer plano (sin tray)..."
if [[ -n "$TS_IP" ]]; then
  echo "   ├─ Abrir en Tailscale : http://${TS_SHORT}:${PORT}"
  echo "   ├─ IP Tailscale       : http://${TS_IP}:${PORT}"
else
  echo "   ├─ Abrir en localhost : http://localhost:${PORT}"
fi
echo "   └─ Detener y liberar  : pulsa Ctrl+C"
echo ""

exec "$BIN" --port "$PORT" serve --no-tray --bind "$BIND_ADDR" ${ALLOW_ARGS[@]+"${ALLOW_ARGS[@]}"}
