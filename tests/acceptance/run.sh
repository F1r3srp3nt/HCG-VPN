#!/usr/bin/env bash
# HCG VPN acceptance test — isolated TEST environment.
#
# Builds a private test network out of Linux network namespaces on this one
# machine and runs real encrypted WireGuard tunnels through the real HCG VPN
# gateway (hcg-vpnd) to real services, including a real HCG Server agent
# (hcg-agent from F1r3srp3nt/HCG-Server). Nothing leaves this machine; no
# production system, real collaborator or real key is involved.
#
#   sudo tests/acceptance/run.sh [--hcg-server-src DIR] [--keep]
#
# Requires: Linux, root, Go, ip (iproute2), nft, wg (wireguard-tools), tcpdump,
# dig, curl, openssl, nc, python3. Kernel WireGuard is not needed (the
# gateway and clients use the embedded userspace implementation).
#
# Topology (all addresses are TEST/private ranges):
#
#   hv-dhcg  (HCG staff device)        ─┐ underlay 172.31.N.0/30 links
#   hv-duni  (Unimatch collaborator)   ─┤ gateway public IP 198.51.100.1
#   hv-duni2 (second Unimatch device)  ─┼──▶ hv-gw  (hcg-vpnd: hcgv-hcg-int :51820,
#   hv-rogue (unauthorized device)     ─┘             hcgv-hcg-dev :51821, hcgv-unimatch :51822)
#                                                   │ s-svc  10.20.0.0/24 ─ hv-svc : HCG Server 10.20.0.10:7610,
#                                                   │                           admin console 10.20.0.20:8443,
#                                                   │                           ungranted port 10.20.0.10:8080
#                                                   │ s-uni  10.30.0.0/24 ─ hv-uni : Unimatch dev app 10.30.0.10:80
#                                                   │ s-mail 10.40.0.0/24 ─ hv-mail: mail TLS endpoint 10.40.0.10:993
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
HCG_SERVER_SRC="${HCG_SERVER_SRC:-}"
KEEP=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --hcg-server-src) HCG_SERVER_SRC="$2"; shift 2 ;;
    --keep) KEEP=1; shift ;;
    *) echo "unknown argument $1" >&2; exit 2 ;;
  esac
done

[[ "$(uname)" == "Linux" ]] || { echo "Linux only" >&2; exit 2; }
[[ $EUID -eq 0 ]] || { echo "run as root (network namespaces)" >&2; exit 2; }
for t in go ip nft wg tcpdump dig curl openssl nc python3; do
  command -v "$t" >/dev/null || { echo "missing tool: $t" >&2; exit 2; }
done

T="$(mktemp -d /tmp/hcg-vpn-acceptance.XXXXXX)"
chmod 700 "$T"
BIN="$T/bin"; mkdir -p "$BIN"
LOG="$ROOT/tests/acceptance/results/acceptance-$(date -u +%Y%m%dT%H%M%SZ).log"
mkdir -p "$(dirname "$LOG")"
exec > >(tee "$LOG") 2>&1

NSES=(hv-gw hv-svc hv-uni hv-mail hv-dhcg hv-duni hv-duni2 hv-rogue)
PIDS=()
cleanup() {
  for n in "${NSES[@]}"; do ip netns pids "$n" 2>/dev/null | xargs -r kill 2>/dev/null; done
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
  sleep 1
  for p in "${PIDS[@]}"; do kill -9 "$p" 2>/dev/null; done
  for n in "${NSES[@]}"; do ip netns del "$n" 2>/dev/null; done
  rm -f /var/run/wireguard/hcgv-*.sock /var/run/wireguard/hcgc-*.sock /var/run/wireguard/hcgr-*.sock
  if [[ $KEEP -eq 0 ]]; then rm -rf "$T"; else echo "kept $T"; fi
}
trap cleanup EXIT

PASS=0; FAIL=0
pass() { echo "  PASS  $1"; PASS=$((PASS+1)); }
fail() { echo "  FAIL  $1"; [[ -n "${2:-}" ]] && echo "        $2" | head -5; FAIL=$((FAIL+1)); }
expect_ok()   { local n="$1"; shift; local o; if o=$("$@" 2>&1); then pass "$n"; else fail "$n" "$o"; fi; }
expect_fail() { local n="$1"; shift; local o; if o=$("$@" 2>&1); then fail "$n" "unexpectedly succeeded: $o"; else pass "$n"; fi; }
section() { echo; echo "== $*"; }
in_ns() { local n="$1"; shift; ip netns exec "$n" "$@"; }
# Run a client command in a device namespace with that device's own data.
dev() { local d="$1"; shift; ip netns exec "hv-$d" env HCG_VPN_HOME="$T/c-$d" HCG_VPN_SOCKET="$T/c-$d/helper.sock" HCG_VPN_STATUS_FILE="$T/c-$d/status.json" "$BIN/hcg-vpn" "$@"; }
http() { local d="$1" url="$2"; ip netns exec "hv-$d" curl -sS -m 4 --noproxy '*' "$url"; }
tcp() { local d="$1" host="$2" port="$3"; ip netns exec "hv-$d" nc -z -w 3 "$host" "$port"; }
wait_for() { local tries="$1"; shift; for _ in $(seq "$tries"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
json() { python3 -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))" "$1"; }

echo "HCG VPN acceptance test — $(date -u +%Y-%m-%dT%H:%M:%SZ) — work dir $T"
echo "kernel $(uname -r); $(go version)"

section "Build"
( cd "$ROOT" && go build -o "$BIN/hcg-vpnd" ./cmd/hcg-vpnd && go build -o "$BIN/hcg-vpn" ./cmd/hcg-vpn \
  && go build -o "$BIN/rawpeer" ./tests/acceptance/rawpeer ) || { echo "build failed"; exit 1; }
"$BIN/hcg-vpnd" version
if [[ -z "$HCG_SERVER_SRC" ]]; then
  for c in "$ROOT/../hcg-server" "$ROOT/../HCG-Server"; do [[ -f "$c/go.mod" ]] && HCG_SERVER_SRC="$c" && break; done
fi
[[ -f "$HCG_SERVER_SRC/go.mod" ]] || { echo "HCG Server source not found; pass --hcg-server-src DIR (git clone https://github.com/F1r3srp3nt/HCG-Server)"; exit 2; }
( cd "$HCG_SERVER_SRC" && go build -o "$BIN/hcg-agent" ./cmd/hcg-agent ) || { echo "hcg-agent build failed"; exit 1; }
echo "HCG Server agent built from $HCG_SERVER_SRC ($(git -C "$HCG_SERVER_SRC" rev-parse --short HEAD 2>/dev/null || echo unknown))"

section "TEST network"
for n in "${NSES[@]}"; do ip netns del "$n" 2>/dev/null; ip netns add "$n"; in_ns "$n" ip link set lo up; done
in_ns hv-gw ip addr add 198.51.100.1/32 dev lo
i=0
for d in dhcg duni duni2 rogue; do
  i=$((i+1))
  ip link add "u-$d" type veth peer name eth0 netns "hv-$d"
  ip link set "u-$d" netns hv-gw
  in_ns hv-gw ip addr add "172.31.$i.1/30" dev "u-$d"; in_ns hv-gw ip link set "u-$d" up
  in_ns "hv-$d" ip addr add "172.31.$i.2/30" dev eth0; in_ns "hv-$d" ip link set eth0 up
  in_ns "hv-$d" ip route add 198.51.100.1/32 via "172.31.$i.1"   # devices reach only the gateway's public address
done
for s in svc:10.20.0 uni:10.30.0 mail:10.40.0; do
  n="${s%%:*}"; net="${s#*:}"
  ip link add "s-$n" type veth peer name eth0 netns "hv-$n"
  ip link set "s-$n" netns hv-gw
  in_ns hv-gw ip addr add "$net.1/24" dev "s-$n"; in_ns hv-gw ip link set "s-$n" up
  in_ns "hv-$n" ip addr add "$net.10/24" dev eth0; in_ns "hv-$n" ip link set eth0 up
  in_ns "hv-$n" ip route add default via "$net.1"
done
in_ns hv-svc ip addr add 10.20.0.20/24 dev eth0
echo "namespaces: ${NSES[*]}"

section "Private services"
mkdir -p "$T/www-admin" "$T/www-uni" "$T/www-other" "$T/hcgserver" "$T/mail"
echo "HCG ADMIN CONSOLE (TEST)" > "$T/www-admin/index.html"
echo "UNIMATCH DEV APP (TEST)" > "$T/www-uni/index.html"
echo "UNGRANTED PORT (TEST)" > "$T/www-other/index.html"
ip netns exec hv-svc python3 -m http.server 8443 --bind 10.20.0.20 --directory "$T/www-admin" >"$T/svc-admin.log" 2>&1 & PIDS+=($!)
ip netns exec hv-svc python3 -m http.server 8080 --bind 10.20.0.10 --directory "$T/www-other" >"$T/svc-other.log" 2>&1 & PIDS+=($!)
ip netns exec hv-uni python3 -m http.server 80 --bind 10.30.0.10 --directory "$T/www-uni" >"$T/svc-uni.log" 2>&1 & PIDS+=($!)
# Mail TLS endpoint with a TEST CA (certificate validation stays on).
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=HCG VPN TEST mail CA" \
  -keyout "$T/mail/ca.key" -out "$T/mail/ca.pem" >/dev/null 2>&1
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=mail.int.hcg-vpn.internal" \
  -keyout "$T/mail/leaf.key" -out "$T/mail/leaf.csr" >/dev/null 2>&1
printf "subjectAltName=DNS:mail.int.hcg-vpn.internal,IP:10.40.0.10\n" > "$T/mail/ext.cnf"
openssl x509 -req -in "$T/mail/leaf.csr" -CA "$T/mail/ca.pem" -CAkey "$T/mail/ca.key" -CAcreateserial -days 2 \
  -extfile "$T/mail/ext.cnf" -out "$T/mail/leaf.pem" >/dev/null 2>&1
cat > "$T/mail/server.py" <<'PY'
import socket, ssl, sys, threading
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(sys.argv[1], sys.argv[2])
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("10.40.0.10", 993)); s.listen(8)
def serve(c):
    try:
        t = ctx.wrap_socket(c, server_side=True); t.sendall(b"* OK HCG TEST IMAP ready\r\n"); t.recv(64); t.close()
    except Exception: pass
while True:
    c, _ = s.accept(); threading.Thread(target=serve, args=(c,), daemon=True).start()
PY
ip netns exec hv-mail python3 "$T/mail/server.py" "$T/mail/leaf.pem" "$T/mail/leaf.key" >/dev/null 2>&1 & PIDS+=($!)
# Wait until every test service listens, so a slow start is reported here and never mistaken for a tunnel failure.
for svc in hv-svc:10.20.0.20:8443 hv-svc:10.20.0.10:8080 hv-uni:10.30.0.10:80 hv-mail:10.40.0.10:993; do
  IFS=: read -r ns host port <<<"$svc"
  wait_for 20 in_ns "$ns" nc -z "$host" "$port" || { echo "test service $host:$port did not start"; exit 1; }
done
echo "test services listening"
# Real HCG Server agent, device API on 10.20.0.10:7610 (development credential store, TEST data dir).
# HCG Server listens beyond loopback only with an explicit "lan" exposure setting; here its "LAN" is the
# private service network behind the VPN gateway, which is exactly the intended deployment.
mkdir -p "$T/hcgserver/data"
printf '{"deviceName":"HCG Server TEST","networkExposure":"lan","discovery":{"advertise":false}}\n' > "$T/hcgserver/data/config.json"
ip netns exec hv-svc env HOME="$T/hcgserver" "$BIN/hcg-agent" run --data-dir "$T/hcgserver/data" --credential-store file \
  --name "HCG Server TEST" --peer-listen 10.20.0.10:7610 --admin-listen 127.0.0.1:7600 >"$T/hcgserver/agent.log" 2>&1 & PIDS+=($!)
wait_for 20 grep -q "fingerprint" "$T/hcgserver/agent.log" || { cat "$T/hcgserver/agent.log"; exit 1; }
HCG_FP_HUMAN="$(grep -m1 -o 'fingerprint .*' "$T/hcgserver/agent.log" | sed 's/^fingerprint //')"
HCG_FP="$(echo "$HCG_FP_HUMAN" | tr -d ' ' | tr 'A-F' 'a-f')"
echo "HCG Server running in hv-svc, identity fingerprint $HCG_FP_HUMAN"
wait_for 10 in_ns hv-svc nc -z 10.20.0.10 7610 || { echo "HCG Server device API not listening"; cat "$T/hcgserver/agent.log"; exit 1; }

section "Gateway"
sed "s/@HCG_SERVER_FINGERPRINT@/$HCG_FP/" "$ROOT/deploy/test/gateway.test.json" > "$T/gateway.json"
GW=(--config "$T/gateway.json" --state-dir "$T/gw-state")
expect_ok "gateway configuration validates" "$BIN/hcg-vpnd" check-config "${GW[@]}"
start_gateway() {
  ip netns exec hv-gw "$BIN/hcg-vpnd" serve "${GW[@]}" >>"$T/gw.log" 2>&1 &
  GW_PID=$!; PIDS+=($GW_PID)
  wait_for 20 in_ns hv-gw nc -z 127.0.0.1 7443
}
start_gateway || { cat "$T/gw.log"; exit 1; }
in_ns hv-gw "$BIN/hcg-vpnd" init "${GW[@]}"
gwadm() { in_ns hv-gw "$BIN/hcg-vpnd" admin "${GW[@]}" "$@"; }
invite() { gwadm invite "$1" "$2" --json | json "d['invitation']"; }

section "Enrollment (per-device keys, single-use invitations, pinned TLS)"
for spec in dhcg:hcg-int:alice@hcg.test duni:unimatch:bob@unimatch.test duni2:unimatch:carol@unimatch.test; do
  IFS=: read -r d ws subj <<<"$spec"
  inv="$(invite "$ws" "$subj")"
  [[ "$inv" == hcgvpn1:* ]] || { fail "invitation for $d" "$inv"; continue; }
  expect_ok "enroll $d into $ws (key generated on the device)" dev "$d" enroll "$inv" --name "test-$d" --platform linux
  [[ "$d" == "duni" ]] && REUSED_INV="$inv"
  key_mode=$(stat -c %a "$T/c-$d/keys/device-$ws.key" 2>/dev/null)
  [[ "$key_mode" == "600" ]] && pass "$d private key stored with mode 0600" || fail "$d private key mode" "$key_mode"
done
expect_fail "a used invitation is refused" dev rogue enroll "$REUSED_INV" --name rogue --platform linux
gwadm devices unimatch
grep -rq "PRIVATE KEY\|$(cat "$T/c-dhcg/keys/device-hcg-int.key")" "$T/gw-state/state.json" \
  && fail "gateway state holds no device private key" || pass "gateway state holds no device private key"

section "Helpers and connection"
for d in dhcg duni duni2; do
  ip netns exec "hv-$d" env HCG_VPN_STATUS_FILE="$T/c-$d/status.json" "$BIN/hcg-vpn" helper --socket "$T/c-$d/helper.sock" \
    --group root --interface "hcgc-$d" --uapi --hcg-server "10.20.0.10:7610=$HCG_FP" >"$T/c-$d/helper.log" 2>&1 & PIDS+=($!)
  wait_for 10 test -S "$T/c-$d/helper.sock"
  expect_ok "connect $d" dev "$d" connect
done
connected() { dev "$1" status --json | json "d['state']" | grep -qx connected; }
for d in dhcg duni duni2; do
  if wait_for 15 connected "$d"; then pass "$d handshake completed (state connected)"; else fail "$d connected" "$(dev "$d" status)"; fi
done
dev dhcg status

section "1. Encrypted tunnel between authorized devices"
MARK="HCGVPN-PLAINTEXT-MARKER-$RANDOM$RANDOM"
ip netns exec hv-gw tcpdump -i u-dhcg -U -w "$T/underlay.pcap" 2>"$T/td1.err" & TD1=$!
ip netns exec hv-gw tcpdump -i hcgv-hcg-int -U -w "$T/inner.pcap" 2>"$T/td2.err" & TD2=$!
wait_for 15 grep -q "listening on" "$T/td1.err"; wait_for 15 grep -q "listening on" "$T/td2.err"; sleep 1
CODE="$(ip netns exec hv-dhcg curl -s -m 5 -o /dev/null -w '%{http_code}' "http://10.20.0.20:8443/$MARK")"
[[ "$CODE" == "404" ]] && pass "request for a marker URL reached the admin console through the tunnel (HTTP $CODE)" || fail "marker request" "HTTP $CODE"
sleep 2; kill $TD1 $TD2; wait $TD1 $TD2 2>/dev/null
if grep -aq "$MARK" "$T/inner.pcap"; then pass "request visible inside the tunnel interface (decrypted at the gateway)"; else fail "marker inside tunnel" ""; fi
if grep -aq "$MARK" "$T/underlay.pcap"; then fail "request content NOT visible on the wire" "plaintext marker found on the underlay"; else pass "request content NOT visible on the wire (underlay capture)"; fi
WGPKTS=$(tcpdump -r "$T/underlay.pcap" -nn 'udp and port 51820' 2>/dev/null | wc -l)
CLEAR=$(tcpdump -r "$T/underlay.pcap" -nn 'host 10.20.0.20 or host 10.60.0.2' 2>/dev/null | wc -l)
[[ $WGPKTS -gt 0 ]] && pass "underlay carries WireGuard UDP/51820 packets ($WGPKTS)" || fail "WireGuard packets on underlay" "0"
[[ $CLEAR -eq 0 ]] && pass "no private addresses appear in cleartext on the underlay" || fail "cleartext private addresses on underlay" "$CLEAR"
tcpdump -r "$T/underlay.pcap" -nn -c 3 'udp and port 51820' 2>/dev/null | sed 's/^/        /'

section "2. Private service access"
expect_ok "HCG staff device reaches the admin console" sh -c "ip netns exec hv-dhcg curl -sS -m 4 http://10.20.0.20:8443/ | grep -q 'HCG ADMIN CONSOLE'"
expect_ok "HCG staff device verifies HCG Server identity through the VPN (pinned SPKI + Device Link)" dev dhcg server-check --address 10.20.0.10:7610 --fingerprint "$HCG_FP"
expect_fail "a wrong HCG Server fingerprint is rejected" dev dhcg server-check --address 10.20.0.10:7610 --fingerprint "$(printf 'ab%.0s' {1..32})"
expect_ok "Unimatch collaborator reaches the Unimatch dev app" sh -c "ip netns exec hv-duni curl -sS -m 4 http://10.30.0.10/ | grep -q 'UNIMATCH DEV APP'"
expect_fail "least privilege: an ungranted port on a granted host is blocked" http dhcg http://10.20.0.10:8080/

section "3. Organization isolation (server-side)"
expect_fail "collaborator cannot reach HCG Server" tcp duni 10.20.0.10 7610
expect_fail "collaborator cannot reach the HCG admin console" tcp duni 10.20.0.20 8443
expect_fail "HCG Internal device is not granted the Unimatch app" tcp dhcg 10.30.0.10 80
# A malicious collaborator rewrites its own WireGuard config and routes to
# send traffic for internal networks and other workspaces into the tunnel.
GWPUB_UNI="$(dev duni status --json | json "d['gateway']['publicKey']")"
in_ns hv-duni wg set hcgc-duni peer "$GWPUB_UNI" allowed-ips 10.62.0.0/24,10.30.0.10/32,10.20.0.0/24,10.40.0.0/24,10.60.0.0/24,10.61.0.0/24
for r in 10.20.0.0/24 10.40.0.0/24 10.60.0.0/24 10.61.0.0/24 10.62.0.0/24; do in_ns hv-duni ip route replace "$r" dev hcgc-duni; done
before=$(in_ns hv-gw nft list chain inet hcg_vpn from_unimatch | grep -o 'packets [0-9]*' | tail -1 | awk '{print $2}')
expect_fail "tampered collaborator client still cannot reach HCG Server (gateway drops it)" tcp duni 10.20.0.10 7610
expect_fail "tampered collaborator client cannot reach the admin console" tcp duni 10.20.0.20 8443
expect_fail "tampered collaborator client cannot reach the mail server" tcp duni 10.40.0.10 993
expect_fail "tampered collaborator client cannot reach an HCG Internal device" in_ns hv-duni ping -c 2 -W 2 10.60.0.2
expect_fail "peer-to-peer inside the collaborator workspace is denied" in_ns hv-duni ping -c 2 -W 2 10.62.0.3
after=$(in_ns hv-gw nft list chain inet hcg_vpn from_unimatch | grep -o 'packets [0-9]*' | tail -1 | awk '{print $2}')
[[ ${after:-0} -gt ${before:-0} ]] && pass "gateway firewall counted the dropped packets ($before → $after)" || fail "drop counter" "$before → $after"
expect_ok "tampered client's allowed traffic still works" sh -c "ip netns exec hv-duni curl -sS -m 4 http://10.30.0.10/ | grep -q UNIMATCH"
bad_cfg="$T/bad-gateway.json"
python3 - "$T/gateway.json" "$bad_cfg" <<'PY'
import json, sys
c = json.load(open(sys.argv[1]))
for w in c["workspaces"]:
    if w["id"] == "unimatch": w["resources"].append("hcg-admin")
json.dump(c, open(sys.argv[2], "w"))
PY
expect_fail "configuration granting an administrative system to collaborators is refused" "$BIN/hcg-vpnd" check-config --config "$bad_cfg"

section "4. Unauthorized peer rejection"
ip netns exec hv-rogue "$BIN/rawpeer" --interface hcgr-rogue >"$T/rogue.log" 2>&1 & PIDS+=($!)
wait_for 10 test -S /var/run/wireguard/hcgr-rogue.sock
umask 077; wg genkey > "$T/rogue.key"; umask 022
in_ns hv-rogue wg set hcgr-rogue private-key "$T/rogue.key" peer "$GWPUB_UNI" endpoint 198.51.100.1:51822 \
  allowed-ips 10.62.0.0/24,10.30.0.0/24,10.20.0.0/24 persistent-keepalive 1
in_ns hv-rogue ip addr add 10.62.0.2/32 dev hcgr-rogue      # even spoofing a legitimate device's address
in_ns hv-rogue ip link set hcgr-rogue up
for r in 10.30.0.0/24 10.20.0.0/24 10.62.0.0/24; do in_ns hv-rogue ip route add "$r" dev hcgr-rogue; done
expect_fail "unknown key cannot reach the Unimatch app" in_ns hv-rogue curl -sS -m 6 http://10.30.0.10/
sleep 3
HS=$(in_ns hv-rogue wg show hcgr-rogue latest-handshakes | awk '{print $2}')
[[ "${HS:-0}" == "0" ]] && pass "gateway never completed a handshake with the unknown key" || fail "rogue handshake" "$HS"
# Stolen profile: a copy of an enrolled device's profile is useless without that device's private key.
dev duni export --workspace unimatch --out "$T/stolen.hcgvpn" >/dev/null
grep -q "PRIVATE" "$T/stolen.hcgvpn" && fail "exported profile contains no private key" || pass "exported profile contains no private key"
mkdir -p "$T/c-rogue"
ip netns exec hv-rogue env HCG_VPN_STATUS_FILE="$T/c-rogue/status.json" "$BIN/hcg-vpn" helper --socket "$T/c-rogue/helper.sock" --group root --interface hcgc-rogue >"$T/c-rogue/helper.log" 2>&1 & PIDS+=($!)
wait_for 10 test -S "$T/c-rogue/helper.sock"
SK="$(python3 -c "import json;print(json.load(open('$T/c-duni/pins.json'))['unimatch'])")"
REQ="$(python3 -c "import json,sys;print(json.dumps({'op':'connect','signedProfile':json.load(open('$T/stolen.hcgvpn')),'signingKey':'$SK','privateKey':open('$T/rogue.key').read().strip()}))")"
OUT="$(echo "$REQ" | in_ns hv-rogue python3 -c "import socket,sys;s=socket.socket(socket.AF_UNIX);s.connect('$T/c-rogue/helper.sock');s.sendall(sys.stdin.buffer.read());print(s.recv(65536).decode())")"
echo "$OUT" | grep -q "does not belong" && pass "stolen profile with another key is refused by the client helper" || fail "stolen profile refused" "$OUT"

section "5. DNS behavior (split DNS, per-workspace, no recursion)"
q() { ip netns exec "hv-$1" dig +short +time=2 +tries=1 @"$2" "$3" A; }
rc() { ip netns exec "hv-$1" dig +time=2 +tries=1 @"$2" "$3" A | grep -o 'status: [A-Z]*' | awk '{print $2}'; }
[[ "$(q dhcg 10.60.0.1 hcg-server.int.hcg-vpn.internal)" == "10.20.0.10" ]] && pass "HCG device resolves hcg-server.int.hcg-vpn.internal → 10.20.0.10" || fail "internal name" "$(q dhcg 10.60.0.1 hcg-server.int.hcg-vpn.internal)"
[[ "$(q duni 10.62.0.1 app.unimatch.hcg-vpn.internal)" == "10.30.0.10" ]] && pass "collaborator resolves app.unimatch.hcg-vpn.internal → 10.30.0.10" || fail "unimatch name" ""
[[ "$(rc duni 10.62.0.1 hcg-server.int.hcg-vpn.internal)" == "REFUSED" ]] && pass "collaborator's DNS refuses HCG internal names" || fail "internal name refused" "$(rc duni 10.62.0.1 hcg-server.int.hcg-vpn.internal)"
[[ "$(rc duni 10.62.0.1 example.com)" == "REFUSED" ]] && pass "workspace DNS does not recurse for public names (no DNS leak via gateway)" || fail "no recursion" ""
[[ "$(rc duni 10.62.0.1 nosuch.unimatch.hcg-vpn.internal)" == "NXDOMAIN" ]] && pass "unknown private name → NXDOMAIN" || fail "nxdomain" ""
expect_fail "collaborator cannot query another workspace's DNS server" q duni 10.60.0.1 hcg-server.int.hcg-vpn.internal
OUTQ="$(q duni 10.60.0.1 hcg-server.int.hcg-vpn.internal 2>&1)"; [[ "$OUTQ" == *10.20.0.10* ]] && fail "no answer from other workspace DNS" "$OUTQ"
DIAG="$(dev dhcg diag --json)"
echo "$DIAG" | json "[c['result'] for c in d['checks'] if c['id']=='dns.match'][0]" | grep -qE 'pass|warn' && pass "client diagnostics: private DNS answers through the tunnel" || fail "diag dns" "$DIAG"

section "6. No unintended access to other networks"
echo "$DIAG" | json "[c['result']+': '+c['detail'] for c in d['checks'] if c['id']=='routes.split'][0]" | grep -q '^pass' && pass "split tunnel: only private routes use the tunnel" || fail "split routing" "$DIAG"
dev dhcg diag | sed 's/^/        /'
ROUTE_OTHER="$(in_ns hv-dhcg ip route get 192.0.2.50 2>&1 || true)"
[[ "$ROUTE_OTHER" != *hcgc-dhcg* ]] && pass "public destinations do not use the VPN interface" || fail "public route" "$ROUTE_OTHER"
expect_fail "devices cannot reach the gateway's management API through the tunnel" tcp dhcg 10.60.0.1 7443
# A host on the gateway's public side that is not using the VPN tries to use the gateway as a plain router.
in_ns hv-rogue ip route replace 10.20.0.0/24 via 172.31.4.1
in_ns hv-rogue ip route replace 10.30.0.0/24 via 172.31.4.1
expect_fail "gateway does not route non-VPN traffic into private networks (HCG Server)" tcp rogue 10.20.0.10 7610
expect_fail "gateway does not route non-VPN traffic into private networks (Unimatch app)" tcp rogue 10.30.0.10 80

section "7. HCG Mail integration (optional status, approved mail route, TLS unchanged)"
MS="$(dev dhcg mail-status --host 10.40.0.10)"
echo "$MS" | json "d['viaApprovedMailRoute']" | grep -qx True && pass "HCG device: mail server reached through the approved mail route" || fail "mail route" "$MS"
TLSOUT="$(echo "x" | ip netns exec hv-dhcg timeout 10 openssl s_client -ign_eof -connect 10.40.0.10:993 -servername mail.int.hcg-vpn.internal -CAfile "$T/mail/ca.pem" -verify_return_error -verify_hostname mail.int.hcg-vpn.internal 2>&1)"
echo "$TLSOUT" | grep -q "Verify return code: 0 (ok)" && echo "$TLSOUT" | grep -q "HCG TEST IMAP ready" && pass "mail TLS through the VPN with full certificate validation" || fail "mail TLS" "$(echo "$TLSOUT" | tail -5)"
MSU="$(dev duni mail-status --host 10.40.0.10)"
echo "$MSU" | json "d['viaApprovedMailRoute']" | grep -qx False && pass "collaborator: no mail route granted" || fail "collaborator mail route" "$MSU"
MSN="$(HCG_VPN_STATUS_FILE=$T/does-not-exist.json "$BIN/hcg-vpn" mail-status --host 10.40.0.10)"
echo "$MSN" | json "d['vpnInstalled']" | grep -qx False && pass "without HCG VPN, HCG Mail is told to connect directly" || fail "mail without vpn" "$MSN"

section "8. Gateway health monitoring"
H="$(gwadm health)"
echo "$H" | json "d['status']" | grep -qx ok && pass "gateway health: ok" || fail "gateway health" "$(echo "$H" | json "d['problems']")"
echo "$H" | json "d['hcgServer']['identityVerified'] and d['hcgServer']['deviceLink']" | grep -qx True && pass "gateway health: HCG Server verified working" || fail "hcg server health" "$H"
echo "$H" | json "', '.join(i['name']+'='+str(i['peersWithRecentHandshake'])+'/'+str(i['peers']) for i in d['interfaces'])" | sed 's/^/        handshakes: /'
in_ns hv-gw nft delete table inet hcg_vpn
H2="$(gwadm health)"; echo "$H2" | json "d['status']" | grep -qx degraded && pass "health reports a removed firewall as degraded" || fail "degraded health" "$H2"
if wait_for 40 sh -c "ip netns exec hv-gw nft list table inet hcg_vpn >/dev/null"; then pass "gateway restored the isolation firewall automatically"; else fail "firewall self-heal" ""; fi
expect_fail "isolation holds again after self-heal" tcp duni 10.20.0.10 7610

section "9. Device revocation"
DUNI2_ID="$(gwadm devices unimatch --json | json "[x['id'] for x in d['Devices'] if x['name']=='test-duni2'][0]")"
DUNI2_PUB="$(gwadm devices unimatch --json | json "[x['publicKey'] for x in d['Devices'] if x['name']=='test-duni2'][0]")"
expect_ok "revoked-to-be device works before revocation" sh -c "ip netns exec hv-duni2 curl -sS -m 4 http://10.30.0.10/ | grep -q UNIMATCH"
gwadm revoke "$DUNI2_ID" --reason "acceptance test" >/dev/null && pass "administrator revoked $DUNI2_ID" || fail "revoke" ""
sleep 1
expect_fail "revoked device loses access immediately (existing session)" http duni2 http://10.30.0.10/
in_ns hv-gw wg show hcgv-unimatch peers | grep -q "$DUNI2_PUB" && fail "revoked peer removed from WireGuard" "" || pass "revoked peer removed from the gateway's WireGuard interface"
in_ns hv-gw nft list set inet hcg_vpn dev_unimatch | grep -q "10.62.0.3" && fail "revoked address removed from firewall" "" || pass "revoked address removed from the firewall allow set"
expect_ok "other devices in the workspace keep working" sh -c "ip netns exec hv-duni curl -sS -m 4 http://10.30.0.10/ | grep -q UNIMATCH"

section "10. Reconnection"
expect_ok "disconnect" dev dhcg disconnect
in_ns hv-dhcg ip link show hcgc-dhcg >/dev/null 2>&1 && fail "interface removed on disconnect" "" || pass "tunnel interface removed on disconnect"
dev dhcg status --json | json "d['state']" | grep -qx disconnected && pass "status: disconnected" || fail "status disconnected" ""
expect_fail "no private access while disconnected" tcp dhcg 10.20.0.20 8443
python3 -c "import json;d=json.load(open('$T/c-dhcg/status.json'));assert d['state']=='disconnected'" && pass "status file for other apps updated" || fail "status file" ""
expect_ok "reconnect" dev dhcg connect
wait_for 15 connected dhcg && pass "reconnected (handshake)" || fail "reconnected" ""
expect_ok "private access restored after reconnect" sh -c "ip netns exec hv-dhcg curl -sS -m 4 http://10.20.0.20:8443/ | grep -q ADMIN"

section "11. Gateway restart recovery"
OLD_GW=$GW_PID
kill -TERM "$GW_PID"; wait "$GW_PID" 2>/dev/null
if kill -0 "$OLD_GW" 2>/dev/null; then fail "gateway stopped on SIGTERM" "still running"; else pass "gateway process exited on SIGTERM (pid $OLD_GW)"; fi
grep -q "shutting down" "$T/gw.log" && pass "gateway shut down cleanly" || fail "clean shutdown" "$(tail -3 "$T/gw.log")"
[[ -z "$(ip -n hv-gw -br link | awk '{print $1}' | grep hcgv)" ]] && pass "tunnel interfaces gone while the gateway is down" || fail "interfaces gone" "$(ip -n hv-gw -br link)"
expect_fail "no access while the gateway is down" tcp dhcg 10.20.0.20 8443
start_gateway && [[ "$GW_PID" != "$OLD_GW" ]] && kill -0 "$GW_PID" && [[ $(grep -c "reconciled (start)" "$T/gw.log") -eq 2 ]] \
  && pass "new gateway process started and restored state from disk (pid $GW_PID)" || fail "gateway restart" "$(tail -5 "$T/gw.log")"
if wait_for 45 sh -c "ip netns exec hv-dhcg curl -sS -m 3 http://10.20.0.20:8443/ | grep -q ADMIN"; then pass "client recovered without any action on the device"; else fail "recovery after restart" "$(dev dhcg status)"; fi
wait_for 30 sh -c "ip netns exec hv-duni curl -sS -m 3 http://10.30.0.10/ | grep -q UNIMATCH" && pass "collaborator recovered too" || fail "collaborator recovery" ""
expect_fail "revocation persisted across the restart" http duni2 http://10.30.0.10/
expect_fail "isolation persisted across the restart" tcp duni 10.20.0.10 7610

section "12. Collaborator removal"
gwadm remove-member unimatch bob@unimatch.test | sed 's/^/        /'
expect_fail "removed collaborator loses access immediately" http duni http://10.30.0.10/
gwadm devices unimatch | sed 's/^/        /'
gwadm audit --limit 12 | json "'\n'.join('        '+e['at'][11:19]+' '+e['actor']+' '+e['action']+' '+e.get('workspace','')+' '+e.get('target','') for e in d['events'])"
grep -q "$(cat "$T/c-duni/keys/device-unimatch.key")" "$T/gw.log" "$T"/c-*/helper.log && fail "no private keys in logs" "" || pass "no device private keys in gateway or helper logs"

echo
echo "== Result: $PASS passed, $FAIL failed  (log: $LOG)"
[[ $FAIL -eq 0 ]]
