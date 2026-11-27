# HCG Mail integration (optional)

HCG Mail ([F1r3srp3nt/HCG-Mail](https://github.com/F1r3srp3nt/HCG-Mail), .NET) works exactly the same with or
without HCG VPN. The integration is read-only and one-directional:

1. **Status.** The HCG VPN helper publishes `hcg.vpn.status/1` (see [CONTRACTS.md](CONTRACTS.md)) to
   - macOS: `/Library/Application Support/HCG VPN/status.json`
   - Linux: `/run/hcg-vpn/status.json`

   World-readable, rewritten every 5 s and on every change; no traffic contents, DNS queries, keys or codes.
2. **Approved mail route.** An administrator may grant a mail server as a resource with `"purpose": "mail"` (e.g.
   IMAPS 993, SMTPS 465/submission 587 on a private address). The profile then lists it under `mailRoute`, and the
   status reports `mailRoute.active` while connected. Only routes the administrator approved are ever used; public
   mail providers are never routed through the VPN (split tunnel).
3. **Nothing changes in TLS.** HCG VPN never proxies, inspects or terminates mail traffic; HCG Mail's TLS and
   certificate validation stay exactly as they are. The acceptance suite verifies a TLS connection with full
   certificate validation through the approved route.

## What HCG Mail can show

`hcg-vpn mail-status --host <mail server>` prints the view HCG Mail would compute (`hcg.vpn.mail-view/1`):
`vpnInstalled`, `connected`, `viaApprovedMailRoute`, `viaVpn`, and a one-sentence explanation. The same logic in C#:

```csharp
// Optional; HCG Mail must keep working when the file is absent or unreadable.
static (bool installed, bool viaMailRoute) HcgVpnMailRoute(System.Net.IPAddress server)
{
    var path = OperatingSystem.IsMacOS() ? "/Library/Application Support/HCG VPN/status.json" : "/run/hcg-vpn/status.json";
    try
    {
        using var doc = System.Text.Json.JsonDocument.Parse(System.IO.File.ReadAllText(path));
        var root = doc.RootElement;
        if (root.GetProperty("format").GetString() != "hcg.vpn.status/1") return (false, false);
        if (root.GetProperty("state").GetString() != "connected") return (true, false);
        if (root.GetProperty("mailRoute").GetProperty("allowedIPs") is { ValueKind: System.Text.Json.JsonValueKind.Array } ips)
            foreach (var cidr in ips.EnumerateArray())
                if (System.Net.IPNetwork.TryParse(cidr.GetString(), out var net) && net.Contains(server)) return (true, true);
        return (true, false);
    }
    catch { return (false, false); } // not installed or not running: connect directly, as always
}
```

This snippet is a proposal for the HCG Mail repository; HCG Mail has **not** been changed by this project.
Diagnostics HCG Mail may add: "Connected through HCG VPN (approved mail route)" / "HCG VPN connected — this mail
server is reached directly" / nothing when HCG VPN is absent.
