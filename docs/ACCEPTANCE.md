# HCG VPN acceptance

Every acceptance requirement is demonstrated with **real WireGuard tunnels and real traffic** — not screenshots — in
an isolated TEST network built from Linux network namespaces on one machine (`tests/acceptance/run.sh`). The real
HCG Server agent (`hcg-agent`, built from F1r3srp3nt/HCG-Server `ff08b00`) runs behind the gateway as a private
service.

Reference run: [`tests/acceptance/results/reference-run.log`](../tests/acceptance/results/reference-run.log) —
**86 passed, 0 failed** (2026-12-11, Linux 6.18, Go 1.24.7, userspace WireGuard on gateway and devices; three consecutive clean runs).

## Test network

| Namespace | Role | Address |
| --- | --- | --- |
| `hv-gw` | HCG VPN gateway (`hcg-vpnd`), workspaces `hcg-int` :51820, `hcg-dev` :51821, `unimatch` :51822 | public 198.51.100.1 |
| `hv-dhcg` | HCG staff device, enrolled in HCG Internal | 10.60.0.2 in tunnel |
| `hv-duni`, `hv-duni2` | Two Unimatch collaborator devices | 10.62.0.2, 10.62.0.3 |
| `hv-rogue` | Unauthorized device / plain host on the public side | — |
| `hv-svc` | HCG Server 10.20.0.10:7610 (real agent), admin console 10.20.0.20:8443, ungranted port 10.20.0.10:8080 | private |
| `hv-uni` | Unimatch dev app 10.30.0.10:80 | private |
| `hv-mail` | Mail TLS endpoint 10.40.0.10:993 (TEST CA) | private |

Devices can reach only the gateway's public address on the underlay; the private networks exist only behind it.

## Requirement → evidence

| Requirement | Checks (section of the run) |
| --- | --- |
| **Actual encrypted tunnel between authorized test devices** | §1: a marker URL is requested through the tunnel; it is visible in a capture on the gateway's tunnel interface (decrypted) and **absent** from a capture on the underlay, which carries only WireGuard UDP/51820; no private address appears in cleartext |
| **Successful connection** | Helpers report `connected` after a real handshake for all three devices; `status` shows handshake age and byte counters |
| **Private service access** | §2: staff device reaches the admin console; verifies **HCG Server's pinned identity and Device Link through the tunnel**; a wrong fingerprint is rejected; collaborator reaches the Unimatch app; an ungranted port on a granted host is blocked |
| **Unauthorized peer rejection** | §4: a device with an unknown key (even spoofing a legitimate tunnel address) gets no handshake and no access; a stolen exported profile contains no private key and is refused with another key; a used invitation is refused |
| **Organization isolation** | §3: collaborator cannot reach HCG Server, admin console or mail; staff device is not granted the Unimatch app; a **tampered collaborator client** (own AllowedIPs and routes widened to internal networks) is still blocked by the gateway, whose drop counters rise; peer-to-peer in the collaborator workspace denied; a configuration granting an administrative system to collaborators is refused |
| **Device revocation** | §9: access ends immediately for an existing session; peer removed from WireGuard; address removed from the firewall allow-set; other devices unaffected. §12: removing a collaborator revokes all their devices |
| **DNS behavior** | §5: workspace names resolve inside their own workspace only; collaborator DNS refuses HCG internal names; no recursion for public names; NXDOMAIN for unknown private names; another workspace's resolver is unreachable; client diagnostics resolve through the tunnel |
| **Reconnection** | §10: disconnect removes the interface and access and updates the status file; reconnect restores access |
| **Gateway restart recovery** | §11: SIGTERM → clean shutdown, interfaces gone, no access; a new process restores state from disk; devices recover **without any action**; revocation and isolation persist |
| **No unintended access to other networks** | §6: split routing verified (only granted prefixes use the tunnel; public destinations do not); devices cannot reach the gateway's management API through the tunnel; the gateway does not route non-VPN traffic into private networks |
| Gateway health monitoring | §8: health `ok` with HCG Server *verified working*; removing the firewall → `degraded`; firewall restored automatically within 30 s; isolation holds again |
| HCG Mail | §7: approved mail route reported; TLS through it with full certificate validation; collaborator has no mail route; without HCG VPN, Mail is told to connect directly |
| Secrets | Device keys stored 0600; gateway state holds no device private key; no private keys in gateway/helper logs |

## Unit tests

`go test ./...` covers keys (RFC 7748 vector, `wg pubkey` compatibility, no implicit serialization), signed
profiles (tamper, wrong key, foreign signature, full-tunnel refusal), invitations, configuration isolation rules and
the production gate, firewall rendering, DNS, IPAM, UAPI conversion, the management API (enrollment over pinned TLS,
single use, expiry, revocation, revoked-key re-enrollment, member removal, wrong pin, auth, rate limit, audit free of
secrets) and the HCG Connect authority (JWKS/ES256, ERP allow/deny, fail-closed cases). The Swift `HCGVPNKit` suite
(76 tests) verifies the same shared fixtures (`testdata/contracts/`), signed by Go.

## Not covered by this run

- Real separate machines and the public internet (namespaces share one kernel; the WireGuard protocol and code paths
  are the same).
- The kernel WireGuard backend, the macOS app and macOS networking (see [STATUS.md](STATUS.md)).
- HCG Connect against the real HCG service (no registration exists yet); tested against a local fake.
