# HCG VPN

**PRIVATE NETWORKS. CONNECTED POSSIBILITIES.**

HCG VPN is the internal, permission-governed private networking platform of Hakmi Capital Group for HCG staff and
authorized collaborators (including the Unimatch development team). It connects authorized devices to private
services — first of all **HCG Server** — through isolated, per-organization workspaces.

| | |
| --- | --- |
| Product ID | `hcg.vpn` |
| Version | `0.1.0-dev` (development; nothing deployed to production) |
| Protocol | `hcg.vpn/1` ([wire contracts](docs/CONTRACTS.md)) |
| Tunnel | **WireGuard** — the reference implementations (wireguard-go embedded, or the Linux kernel module). No custom cryptography |

> Status: the Linux gateway, Linux client and helper are implemented and pass an 86-check acceptance test with real
> encrypted tunnels in an isolated TEST network (see [docs/ACCEPTANCE.md](docs/ACCEPTANCE.md)). The macOS app's
> library compiles and passes its tests on Linux; **the macOS app itself has not yet been built or run on a Mac**.
> No production gateway has been deployed, no real collaborator enrolled, and nothing has been published to HCG
> Store or TestFlight. Full detail: [docs/STATUS.md](docs/STATUS.md).

## What it does

- **Organization isolation, enforced on the gateway.** Each workspace (HCG Internal, HCG Development, Unimatch
  Collaborators, future organizations) has its own WireGuard interface, key, subnet, DNS and firewall section.
  Cross-workspace traffic is denied by default; collaborator workspaces can never be granted internal or
  administrative resources (refused at configuration time); a tampered client cannot reach anything not granted.
- **Per-device keys.** Each device generates its own key; only the public key leaves it. Single-use, expiring
  invitations; pinned TLS to the management API; Ed25519-signed profiles.
- **Least privilege.** Grants are prefix + protocol + ports. Split tunnel only: just the granted routes use the VPN.
  Split DNS: only the workspace domain goes to the workspace resolver, which never recurses.
- **Immediate revocation** of a device or a whole collaborator, persisted across restarts.
- **Health and diagnostics.** Gateway health (interfaces, firewall, forwarding, DNS, HCG Server identity), client
  diagnostics (handshake, split routing, DNS, management identity, HCG Server identity), audit log.
- **Central identity.** Production uses HCG Connect tokens and ERP App Access — no separate identity authority. One
  issuer is pinned per environment and its discovery is validated before any token is accepted
  (`hcg.migration.contract@1.0.4`); there is no default issuer and the pre-migration one is refused. HCG UEM device
  trust plugs in when its API exists.
- **HCG Server connectivity.** Devices reach HCG Server's device API through the tunnel and verify its pinned
  identity; the gateway monitors it. HCG Server is not modified.
- **HCG Mail (optional).** A read-only status file tells HCG Mail whether an approved mail route is active. TLS is
  never touched; HCG Mail works the same without HCG VPN.

It deliberately does **not** offer full-tunnel routing, traffic disguise, obfuscation, or any feature for evading
institutional network controls, and it logs no traffic contents or DNS queries.

## Repository layout

```
cmd/hcg-vpnd/            gateway daemon + local admin CLI
cmd/hcg-vpn/             device CLI + root helper (Linux, macOS)
internal/                core packages (see docs/ARCHITECTURE.md)
  contracts/ profile/ wgkey/          wire formats, signed profiles, WireGuard keys
  model/ firewall/ dnsserver/ ipam/   configuration + isolation rules, nftables policy, private DNS
  gateway/ mgmt/ store/ secretfile/   reconciler, management API, state, protected key files
  wg/ netcfg/                         WireGuard backends (userspace/kernel), addresses/routes/DNS per OS
  identity/ uem/                      HCG Connect + TEST local admin, HCG UEM adapter boundary
  client/ hcgserver/ hcgmail/         device side, HCG Server identity probe, HCG Mail view
macos/HCGVPNApp/         native macOS app (SwiftUI) + HCGVPNKit library + tests
deploy/                  TEST config, production example (refused until approved), systemd, sysctl
tests/acceptance/        isolated TEST network acceptance suite (network namespaces, real tunnels)
testdata/contracts/      shared Go/Swift wire fixtures (public data only)
docs/                    architecture, threat model, deployment, integrations, roadmap, status
```

## Quick start (TEST environment, Linux)

Requirements: Go 1.24+, root, `ip`, `nft`, `wg`; for the acceptance suite also `tcpdump dig curl openssl nc
python3` and a checkout of HCG-Server.

```bash
go test ./...
```

```bash
sudo tests/acceptance/run.sh --hcg-server-src ../HCG-Server
```

The suite builds everything, creates an isolated namespace network, starts a real HCG Server agent, the gateway,
three enrolled devices and a rogue device, and verifies every acceptance requirement (results in
`tests/acceptance/results/`). Manual installation of a gateway and clients: [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).
macOS app: [docs/MACOS-APP.md](docs/MACOS-APP.md).

## Documentation

| Document | Contents |
| --- | --- |
| [ARCHITECTURE.md](docs/ARCHITECTURE.md) | Modules, interchangeable adapters, data flows |
| [THREAT-MODEL.md](docs/THREAT-MODEL.md) | Assets, adversaries, threats, mitigations, residual risks |
| [CONTRACTS.md](docs/CONTRACTS.md) | Every wire format (Go and Swift implement it) |
| [DEPLOYMENT.md](docs/DEPLOYMENT.md) | TEST → production, firewall requirements, routing, operating costs, recovery |
| [HCG-SERVER.md](docs/HCG-SERVER.md) | How HCG VPN connects to HCG Server without changing it |
| [HCG-CONNECT-VPN-REGISTRATION.md](docs/HCG-CONNECT-VPN-REGISTRATION.md) | What central HCG must issue (nothing invented); HCG UEM |
| [HCG-MAIL.md](docs/HCG-MAIL.md) | Optional HCG Mail integration |
| [MACOS-APP.md](docs/MACOS-APP.md) | The macOS app: build, helper install, signing status |
| [ROADMAP.md](docs/ROADMAP.md) | Phases 1–4 and platform entitlement requirements |
| [ACCEPTANCE.md](docs/ACCEPTANCE.md) | Acceptance criteria → tests → results |
| [STATUS.md](docs/STATUS.md) | What is implemented, verified, and still open |
