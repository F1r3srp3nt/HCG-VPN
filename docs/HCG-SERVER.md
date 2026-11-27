# HCG VPN and HCG Server

HCG VPN connects authorized devices to **HCG Server** ([F1r3srp3nt/HCG-Server](https://github.com/F1r3srp3nt/HCG-Server))
without changing HCG Server. This was verified against HCG Server commit `ff08b00` (agent `0.1.0`), running the real
`hcg-agent` behind the gateway in the acceptance suite.

## What HCG Server offers that HCG VPN uses

| HCG Server | Port | Trust |
| --- | --- | --- |
| Device API / Device Link (`/peer/v1/…`, `hcg.devicelink/1`) | 7610 | TLS 1.3, self-signed; identity = SHA-256 of the SPKI (the fingerprint `hcg-agent run` prints) |
| HTTPS gateway for hosted services (`/s/<id>/`) | 7620 | HCG Server Local CA; access codes / app tickets |
| Admin API | 7600 | loopback only — **never** granted through the VPN |

HCG Server listens beyond loopback only when its owner sets `networkExposure: "lan"`. With HCG VPN, its "LAN" is the
private service network behind the VPN gateway, so it is never exposed to the internet.

## How they connect

```
device ══WireGuard══▶ HCG VPN gateway ──(private network, masquerade)──▶ HCG Server 10.20.0.10:7610 / :7620
   └─ pinned TLS to HCG Server's own identity, end to end through the tunnel ─┘
```

1. **A resource grant**, classified `internal`, purpose `hcg-server`, TCP 7610 and 7620 only:
   ```json
   {"name": "hcg-server", "cidr": "10.20.0.10/32", "protocol": "tcp", "ports": [7610, 7620], "purpose": "hcg-server", "classification": "internal"}
   ```
   Collaborator workspaces cannot be granted it (configuration is refused).
2. **Private DNS:** `hcg-server.<workspace domain>` → HCG Server's address, only in granted workspaces.
3. **Identity verification through the tunnel:** `hcg-vpn server-check --address 10.20.0.10:7610 --fingerprint …`
   (and the `hcg-server.identity` diagnostics check) opens TLS 1.3 to the device API, requires the pinned SPKI
   fingerprint, and confirms Device Link answers (`protocol: hcg.devicelink/1` in its error body for an
   unauthenticated request). It sends no credentials and never pairs.
4. **Gateway health** probes the same thing from the gateway (`hcgServer` in `gateway.json`) and reports it in HCG
   Server's vocabulary: *configured → reachable → verified working*.
5. HCG apps then use HCG Server exactly as on a local network: Device Link pairing, approval and permissions stay
   HCG Server's own explicit steps. The VPN adds reachability; it never grants HCG Server permissions.

## Gateway hosting options

| Option | Status | Notes |
| --- | --- | --- |
| **Dedicated Linux gateway** (recommended) | Implemented, tested | `hcg-vpnd` on its own VM; HCG Server untouched. Masquerade mode needs no routes on HCG Server's network |
| Gateway on the same Linux host as HCG Server | Possible | Set `allowOtherForwarding: true` if that host routes other traffic; grant HCG Server's LAN address. HCG Server's Linux support is still "development/testing" per its own README |
| Gateway as an HCG Server **hosted service** | Not possible today | HCG Server hosted services are sandboxed, loopback-only, unprivileged native processes; a WireGuard gateway needs `CAP_NET_ADMIN`, UDP on a public interface and firewall control. Doing this would require changing HCG Server's hosting model, which is out of scope |
| HCG VPN management UI published through HCG Server's gateway | Future | Would need an HCG Server manifest with `network.outbound`; not built |

## HCG Server on macOS

When HCG Server runs on a Mac (its supported platform), put the Mac on the private network behind the gateway (or
grant its LAN address) and set its exposure to `lan`; the grant and checks above are unchanged. Confirm the Mac's
firewall allows TCP 7610/7620 from the gateway's private address only.
