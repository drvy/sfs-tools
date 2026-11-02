#!/usr/bin/env bash
# Force an Android phone through local Burp without using the Wi-Fi proxy.
# Unity ignores the system proxy. The phone joins a WireGuard tunnel on this
# PC; only the listed TCP ports are DNATed to Burp's invisible listener.
# The game's own raw TCP socket (not HTTP/HTTPS) is masqueraded, not
# intercepted: add its port(s) to a NAT rule yourself if you need that too.
# Usage: android-burp.sh {up|down|status|qr} [burp_port]
# `up` asks interactively which interface to use as the uplink (Wi-Fi,
# USB/Ethernet, a VPN, ...) when more than one has an IPv4 address, and
# remembers the choice as the default for next time. Set OUT_IFACE=<iface>
# to skip the prompt and force one (also needed for a non-interactive run),
# e.g.: sudo OUT_IFACE=wlan0 ./android-burp.sh up
# ENDPOINT=<ip> similarly forces the address advertised to the phone.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE_DIR="${STATE_DIR:-$SCRIPT_DIR/proxy-state}"
IFACE="${IFACE:-tun0}"
NET="10.88.0.0/24"
SERVER_IP="10.88.0.1"
CLIENT_IP="10.88.0.2"
WG_PORT="51820"
# HTTP(S) plus any cleartext ports your target app uses. Edit this list for
# your own target, and keep the app's own raw game socket off it (see above).
REDIR_PORTS=(80 443 8080 8443)
BURP_PORT="${2:-8080}"
MARK="android-mitm-proxy"

if [[ "$(id -u)" -ne 0 ]]; then
  exec sudo -- "$0" "$@"
fi

OWNER="${SUDO_USER:-root}"

die() {
  echo "android-burp: $*" >&2
  exit 1
}

need() {
  command -v "$1" >/dev/null 2>&1 || die "missing $1"
}

endpoint_ip() {
  if [[ -n "${ENDPOINT:-}" ]]; then
    printf '%s\n' "$ENDPOINT"
    return
  fi
  ip -4 route get 1.1.1.1 | awk '{for (i = 1; i <= NF; i++) if ($i == "src") { print $(i + 1); exit }}'
}

default_route_iface() {
  ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i + 1); exit }}'
}

# Interactive picker: lists every interface with an IPv4 address (skipping
# loopback and the tunnel interface itself) so the operator does not need to know
# interface names, remembers the last choice as the default, and only runs
# when attached to a terminal -- a non-interactive invocation (cron, CI)
# falls back to the default-route guess instead of hanging on a prompt.
pick_iface() {
  local cache="$STATE_DIR/out_iface_choice"
  local previous=""
  [[ -f "$cache" ]] && previous="$(cat "$cache")"
  local default
  default="$(default_route_iface)"
  local -a names=()
  local -a lines=()
  local name addr state tag
  while IFS= read -r name; do
    [[ "$name" == "lo" || "$name" == "$IFACE" ]] && continue
    addr="$(ip -4 -o addr show dev "$name" 2>/dev/null | awk '{print $4; exit}')"
    [[ -n "$addr" ]] || continue
    state="$(ip -o link show dev "$name" | grep -q ' state UP ' && echo up || echo down)"
    tag=""
    [[ "$name" == "$default" ]] && tag="$tag (default route)"
    [[ "$name" == "$previous" ]] && tag="$tag (last used)"
    names+=("$name")
    lines+=("$name  $addr  $state$tag")
  done < <(ip -4 -o link show | awk -F': ' '{print $2}')
  [[ ${#names[@]} -gt 0 ]] || die "no usable network interface found (set OUT_IFACE manually)"
  if (( ${#names[@]} == 1 )); then
    printf '%s\n' "${names[0]}"
    return
  fi
  echo "Select the uplink interface for the phone's traffic:" >&2
  local i
  for i in "${!names[@]}"; do
    printf '  %d) %s\n' "$((i + 1))" "${lines[$i]}" >&2
  done
  local prompt="> "
  local default_index=""
  if [[ -n "$previous" ]]; then
    for i in "${!names[@]}"; do
      [[ "${names[$i]}" == "$previous" ]] && default_index="$((i + 1))"
    done
  fi
  [[ -n "$default_index" ]] && prompt="> [${default_index}] "
  local choice
  while true; do
    if ! read -r -p "$prompt" choice < /dev/tty; then
      die "no terminal to ask on (set OUT_IFACE=<iface> instead)"
    fi
    [[ -z "$choice" && -n "$default_index" ]] && choice="$default_index"
    if [[ "$choice" =~ ^[0-9]+$ ]] && (( choice >= 1 && choice <= ${#names[@]} )); then
      install -d -m 700 "$STATE_DIR"
      printf '%s\n' "${names[$((choice - 1))]}" | tee "$cache" >/dev/null
      chown "$OWNER:$OWNER" "$cache" 2>/dev/null || true
      return
    fi
    echo "enter a number 1-${#names[@]}" >&2
  done
}

out_iface() {
  if [[ -n "${OUT_IFACE:-}" ]]; then
    printf '%s\n' "$OUT_IFACE"
    return
  fi
  if [[ -r /dev/tty ]]; then
    pick_iface
    return
  fi
  default_route_iface
}

burp_listening() {
  ss -ltn | awk 'NR > 1 { print $4 }' | grep -Eq "(^|:)${BURP_PORT}$"
}

write_keys() {
  install -d -m 700 "$STATE_DIR"
  if [[ ! -f "$STATE_DIR/server.key" ]]; then
    wg genkey | tee "$STATE_DIR/server.key" | wg pubkey > "$STATE_DIR/server.pub"
    wg genkey | tee "$STATE_DIR/client.key" | wg pubkey > "$STATE_DIR/client.pub"
    chmod 600 "$STATE_DIR/server.key" "$STATE_DIR/client.key"
  fi
  local endpoint pub_server pub_client
  endpoint="$(endpoint_ip)"
  pub_server="$(cat "$STATE_DIR/server.pub")"
  pub_client="$(cat "$STATE_DIR/client.pub")"
  [[ -n "$endpoint" ]] || die "could not pick a LAN address for the phone to reach"
  cat > "$STATE_DIR/phone.conf" <<EOF
[Interface]
PrivateKey = $(cat "$STATE_DIR/client.key")
Address = ${CLIENT_IP}/32
DNS = 1.1.1.1
MTU = 1280

[Peer]
PublicKey = ${pub_server}
Endpoint = ${endpoint}:${WG_PORT}
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
EOF
  chmod 600 "$STATE_DIR/phone.conf"
  qrencode -o "$STATE_DIR/phone.png" -r "$STATE_DIR/phone.conf"
  chmod 600 "$STATE_DIR/phone.png"
  printf '%s\n' "$endpoint" > "$STATE_DIR/endpoint"
  cat > "$STATE_DIR/wg0.conf" <<EOF
[Interface]
PrivateKey = $(cat "$STATE_DIR/server.key")
ListenPort = ${WG_PORT}

[Peer]
PublicKey = ${pub_client}
AllowedIPs = ${CLIENT_IP}/32
EOF
  chmod 600 "$STATE_DIR/wg0.conf"
  chown -R "$OWNER:$OWNER" "$STATE_DIR" || true
}

add_rules() {
  local out="$1"
  iptables -t nat -N MOBPROXY 2>/dev/null || iptables -t nat -F MOBPROXY
  iptables -t nat -N MOBPROXY-POST 2>/dev/null || iptables -t nat -F MOBPROXY-POST
  iptables -N MOBPROXY-FWD 2>/dev/null || iptables -F MOBPROXY-FWD
  iptables -N MOBPROXY-IN 2>/dev/null || iptables -F MOBPROXY-IN

  local port
  for port in "${REDIR_PORTS[@]}"; do
    iptables -t nat -A MOBPROXY -p tcp --dport "$port" -m comment --comment "$MARK" \
      -j DNAT --to-destination "127.0.0.1:${BURP_PORT}"
  done
  iptables -t nat -A MOBPROXY-POST -s "$NET" -o "$out" -m comment --comment "$MARK" -j MASQUERADE
  iptables -A MOBPROXY-FWD -i "$IFACE" -o "$out" -m comment --comment "$MARK" -j ACCEPT
  iptables -A MOBPROXY-FWD -i "$out" -o "$IFACE" -m conntrack --ctstate RELATED,ESTABLISHED \
    -m comment --comment "$MARK" -j ACCEPT
  iptables -A MOBPROXY-IN -p udp --dport "$WG_PORT" -m comment --comment "$MARK" -j ACCEPT
  iptables -A MOBPROXY-IN -i "$IFACE" -m comment --comment "$MARK" -j ACCEPT

  iptables -t nat -C PREROUTING -i "$IFACE" -j MOBPROXY 2>/dev/null \
    || iptables -t nat -I PREROUTING 1 -i "$IFACE" -m comment --comment "$MARK" -j MOBPROXY
  iptables -t nat -C POSTROUTING -j MOBPROXY-POST 2>/dev/null \
    || iptables -t nat -I POSTROUTING 1 -m comment --comment "$MARK" -j MOBPROXY-POST
  iptables -C FORWARD -j MOBPROXY-FWD 2>/dev/null \
    || iptables -I FORWARD 1 -m comment --comment "$MARK" -j MOBPROXY-FWD
  iptables -C INPUT -j MOBPROXY-IN 2>/dev/null \
    || iptables -I INPUT 1 -m comment --comment "$MARK" -j MOBPROXY-IN
}

del_jump() {
  local table="$1"
  shift
  while iptables -t "$table" -C "$@" 2>/dev/null; do
    iptables -t "$table" -D "$@"
  done
}

cmd_down() {
  del_jump nat PREROUTING -i "$IFACE" -j MOBPROXY
  del_jump nat PREROUTING -i "$IFACE" -m comment --comment "$MARK" -j MOBPROXY
  del_jump nat POSTROUTING -j MOBPROXY-POST
  del_jump nat POSTROUTING -m comment --comment "$MARK" -j MOBPROXY-POST
  del_jump filter FORWARD -j MOBPROXY-FWD
  del_jump filter FORWARD -m comment --comment "$MARK" -j MOBPROXY-FWD
  del_jump filter INPUT -j MOBPROXY-IN
  del_jump filter INPUT -m comment --comment "$MARK" -j MOBPROXY-IN
  iptables -t nat -F MOBPROXY 2>/dev/null || true
  iptables -t nat -X MOBPROXY 2>/dev/null || true
  iptables -t nat -F MOBPROXY-POST 2>/dev/null || true
  iptables -t nat -X MOBPROXY-POST 2>/dev/null || true
  iptables -F MOBPROXY-FWD 2>/dev/null || true
  iptables -X MOBPROXY-FWD 2>/dev/null || true
  iptables -F MOBPROXY-IN 2>/dev/null || true
  iptables -X MOBPROXY-IN 2>/dev/null || true
  if ip link show "$IFACE" >/dev/null 2>&1; then
    ip link del "$IFACE"
  fi
  if [[ -f "$STATE_DIR/sysctl.ip_forward" ]]; then
    sysctl -w "net.ipv4.ip_forward=$(cat "$STATE_DIR/sysctl.ip_forward")" >/dev/null
  fi
  if [[ -f "$STATE_DIR/sysctl.route_localnet" ]]; then
    sysctl -w "net.ipv4.conf.all.route_localnet=$(cat "$STATE_DIR/sysctl.route_localnet")" >/dev/null
  fi
  echo "down"
}

cmd_up() {
  need wg
  need iptables
  need qrencode
  need ss
  modprobe wireguard
  write_keys
  if ! burp_listening; then
    echo "Burp is not listening on 127.0.0.1:${BURP_PORT}."
    echo "Proxy listener, bind 127.0.0.1:${BURP_PORT}, invisible proxying on, intercept off."
    echo "Phone profile: ${STATE_DIR}/phone.conf"
    echo "QR: ${STATE_DIR}/phone.png"
    exit 2
  fi
  cmd_down >/dev/null
  sysctl -n net.ipv4.ip_forward > "$STATE_DIR/sysctl.ip_forward"
  sysctl -n net.ipv4.conf.all.route_localnet > "$STATE_DIR/sysctl.route_localnet"
  sysctl -w net.ipv4.ip_forward=1 >/dev/null
  sysctl -w net.ipv4.conf.all.route_localnet=1 >/dev/null
  ip link add "$IFACE" type wireguard
  wg setconf "$IFACE" "$STATE_DIR/wg0.conf"
  ip address add "${SERVER_IP}/24" dev "$IFACE"
  ip link set "$IFACE" up
  local out
  out="$(out_iface)"
  [[ -n "$out" ]] || die "no default route (set OUT_IFACE=<iface> to force one)"
  ip link show "$out" >/dev/null 2>&1 || die "OUT_IFACE=$out does not exist"
  printf '%s\n' "$out" > "$STATE_DIR/out_iface"
  add_rules "$out"
  echo "up endpoint=$(cat "$STATE_DIR/endpoint"):${WG_PORT} out=${out} burp=127.0.0.1:${BURP_PORT}"
  echo "redirect tcp: ${REDIR_PORTS[*]}"
  echo "phone profile: ${STATE_DIR}/phone.conf"
  echo "QR: ${STATE_DIR}/phone.png"
}

cmd_status() {
  if ip link show "$IFACE" >/dev/null 2>&1; then
    wg show "$IFACE"
  else
    echo "interface ${IFACE} is down"
  fi
  if burp_listening; then
    echo "burp port ${BURP_PORT} is open"
  else
    echo "burp port ${BURP_PORT} is closed"
  fi
}

cmd_qr() {
  [[ -f "$STATE_DIR/phone.conf" ]] || die "run up first"
  qrencode -t ANSIUTF8 < "$STATE_DIR/phone.conf"
}

case "${1:-}" in
  up) cmd_up ;;
  down) cmd_down ;;
  status) cmd_status ;;
  qr) cmd_qr ;;
  *) die "usage: $0 {up|down|status|qr} [burp_port]" ;;
esac
