# Deploying HCG VPN

> **No production gateway may be deployed and no real collaborator enrolled without the HCG owner's explicit
> approval.** The software enforces part of this: `environment: "production"` is refused unless
> `productionApproval` (who, when, reference) is recorded, the authority is HCG Connect and the nftables firewall is
> on. Everything below up to "Production" is for the isolated TEST environment.

## 1. TEST environment

The reference TEST environment is the acceptance suite: an isolated network of Linux namespaces on one machine,
with a real gateway, a real HCG Server agent and real tunnels.

```bash
sudo tests/acceptance/run.sh --hcg-server-src ../HCG-Server
```

To try a gateway on a separate TEST VM, follow section 2 with `deploy/test/gateway.test.json` (replace
`@HCG_SERVER_FINGERPRINT@`, `publicEndpoint` and `managementUrl`), using test accounts only.

## 2. Linux gateway

**Host:** a dedicated Linux VM or server (Ubuntu 24.04 LTS or Debian 12 recommended), public IPv4, kernel ≥ 5.6
(WireGuard module built in) or any kernel with `/dev/net/tun` for userspace mode. Needs `iproute2`, `nftables`,
`wireguard-tools`.

```bash
sudo apt-get install -y iproute2 nftables wireguard-tools
```

```bash
go build -trimpath -o hcg-vpnd ./cmd/hcg-vpnd && sudo install -m 0755 hcg-vpnd /usr/local/bin/
```

```bash
sudo install -d -m 0755 /etc/hcg-vpn && sudo install -m 0644 deploy/test/gateway.test.json /etc/hcg-vpn/gateway.json
```

Edit `/etc/hcg-vpn/gateway.json`, then:

```bash
sudo hcg-vpnd check-config --config /etc/hcg-vpn/gateway.json
```

```bash
sudo install -m 0644 deploy/sysctl-hcg-vpn.conf /etc/sysctl.d/90-hcg-vpn.conf && sudo sysctl --system
```

```bash
sudo install -m 0644 deploy/systemd/hcg-vpnd.service /etc/systemd/system/ && sudo systemctl daemon-reload && sudo systemctl enable --now hcg-vpnd
```

```bash
sudo hcg-vpnd init --config /etc/hcg-vpn/gateway.json
```

`init` prints the management TLS fingerprint and each workspace's public key. Administer locally:

```bash
sudo hcg-vpnd admin workspaces
```

```bash
sudo hcg-vpnd admin invite unimatch person@example.com --ttl 15
```

```bash
sudo hcg-vpnd admin devices unimatch
```

```bash
sudo hcg-vpnd admin revoke dev_… --reason "laptop lost"
```

```bash
sudo hcg-vpnd admin remove-member unimatch person@example.com
```

```bash
sudo hcg-vpnd admin health
```

### Choosing the WireGuard backend

`kernel` (default) is faster and is what production should use; it needs the `wireguard` module (`modprobe
wireguard`). `userspace` embeds wireguard-go, needs only `/dev/net/tun`, and is what the acceptance suite exercises.
**Kernel mode has not been exercised in this repository's tests** (the build container has no WireGuard module);
test it on the TEST VM before relying on it.

## 3. Firewall requirements (outside the gateway)

| Direction | Port | Purpose | Source |
| --- | --- | --- | --- |
| Inbound | UDP `listenPort` of each workspace (51820–51822 in the TEST config) | WireGuard | Internet (devices) |
| Inbound | TCP 7443 | Management API: enrollment and admin | Internet for enrollment, or restrict to known networks and enroll through them; admin calls normally use `127.0.0.1` |
| Inbound | TCP 22 | SSH administration | Administrators' addresses only |
| Outbound | to each granted resource (e.g. HCG Server TCP 7610/7620) | forwarded device traffic | — |
| Outbound | TCP 443 to the pinned HCG Connect issuer's host (from the migration contract) and the ERP API origin (`beta.hakmicapitalgroup.com`) | issuer discovery, signing keys and ERP permission checks (HCG Connect authority only) | — |

Everything else inbound can be dropped. HCG VPN installs its own nftables table `inet hcg_vpn`; it only matches
HCG VPN interfaces, except that with `allowOtherForwarding: false` (default, for dedicated gateways) **all forwarding
not involving HCG VPN interfaces is dropped**. Set it to `true` only if the host must also route other traffic.

## 4. Routing

Two modes per workspace (`nat`):

- **`masquerade` (default):** traffic from devices leaves the gateway with the gateway's address on the private
  network. Private services need **no route changes** — this is how HCG Server is reached without modification.
  Services see the gateway, not the individual device (the gateway audit log maps device ↔ tunnel address).
- **`routed`:** device addresses are preserved. The private network must route each workspace subnet
  (`10.60.0.0/24`, …) back via the gateway's private address. Use when services must apply per-device policy.

Workspace subnets, resource prefixes and the gateway's own networks must not overlap (validated). Clients receive
only the granted prefixes as routes (split tunnel).

## 5. Devices

**Linux:**

```bash
go build -o hcg-vpn ./cmd/hcg-vpn && sudo install -m 0755 hcg-vpn /usr/local/bin/
```

```bash
sudo groupadd -f hcg-vpn && sudo install -m 0644 deploy/systemd/hcg-vpn-helper.service /etc/systemd/system/ && sudo systemctl enable --now hcg-vpn-helper
```

```bash
sudo hcg-vpn enroll 'hcgvpn1:…' --name "my-laptop"
```

```bash
sudo hcg-vpn connect
```

```bash
hcg-vpn status
```

```bash
hcg-vpn diag
```

Split DNS is applied through systemd-resolved when present; otherwise private names are answered only when queried
at the workspace DNS address (shown by `status` and `diag`).

**macOS:** see [MACOS-APP.md](MACOS-APP.md).

## 6. Production

Prerequisites, all of which need the owner:

1. **Explicit approval** to deploy, recorded in `productionApproval` (`approvedBy`, `approvedAt`, `reference`).
2. **HCG Connect registration** for product `hcg.vpn` and its feature keys, trusted app clients, and an HCG
   organisation ID for each workspace ([HCG-CONNECT-VPN-REGISTRATION.md](HCG-CONNECT-VPN-REGISTRATION.md)), made
   by the Owner through HCG Connect against the **post-migration issuer**. The production issuer is published in
   `hcg.migration.contract` 1.1.0; pin it in `authority.hcgConnect.issuer` and confirm with
   `hcg-vpnd check-issuer`. HCG VPN has no default issuer and refuses the pre-migration one. Production refuses the
   local administrator token.
3. A DNS name for `publicEndpoint`/`managementUrl` and the host's firewall per section 3.
4. A successful run of the acceptance suite on the release being deployed, and a TEST VM trial of kernel mode.

`deploy/production/gateway.production.example.json` is a starting point; it is **refused by `check-config`** until
the approval, the pinned issuer and the other HCG Connect values are filled in.

## 7. Operating costs (estimates — verify current prices)

| Item | Sizing | Typical cost |
| --- | --- | --- |
| Gateway VM | 2 vCPU, 2–4 GB RAM, kernel WireGuard: comfortably hundreds of devices and several hundred Mbit/s | roughly €5–25 / month at common European cloud providers |
| Traffic | Only granted private traffic (split tunnel). Most providers include 1–20 TB/month | usually included |
| Static IPv4 | one | often included, otherwise ~€1–4 / month |
| DNS name | one record in an existing HCG zone | none |
| Second (standby) gateway, optional | same as above | same as above |
| Apple Developer Program (for signed macOS/iOS builds) | per organization | USD 99 / year |
| Effort | patching monthly, key/backup checks quarterly | operator time |

Userspace mode costs more CPU per Mbit than kernel mode; use kernel mode in production.

## 8. Backup and recovery

**Back up** (encrypted, access-restricted): `/etc/hcg-vpn/gateway.json` and the whole `/var/lib/hcg-vpn/`
directory (`state.json` + `keys/`). The `keys/` directory holds the gateway's private keys: treat the backup as a
secret.

| Situation | Procedure | Effect on devices |
| --- | --- | --- |
| Process crash / host reboot | systemd restarts `hcg-vpnd`; it rebuilds interfaces, firewall and peers from disk | None: tunnels re-handshake automatically (verified: §11 of the acceptance suite) |
| Firewall table removed by someone | Re-applied by the next reconcile (≤ 30 s); health shows `degraded` meanwhile | None |
| Host lost, backup available | New host → install → restore `/etc/hcg-vpn` and `/var/lib/hcg-vpn` (preserve 0700/0600) → keep the same public IP/DNS name → start | None if the address/name is unchanged; otherwise reissue profiles |
| Host lost, no backup | New gateway = new keys and signing key | Every device must `forget` the workspace and enroll again with a new invitation |
| Gateway key suspected compromised | Stop the gateway; delete `keys/wg-<ws>.key` (and `profile-signing.ed25519`, `management-tls.*` if the host was compromised); start; re-enroll devices | Re-enrollment required |
| A device lost/stolen | `hcg-vpnd admin revoke <device>` | Immediate |
| Collaborator leaves | `hcg-vpnd admin remove-member <ws> <subject>` | Immediate for all their devices |

Check after any recovery: `hcg-vpnd admin health` (status `ok`, firewall loaded, interfaces up, HCG Server verified)
and `hcg-vpn diag` on one device per workspace.
