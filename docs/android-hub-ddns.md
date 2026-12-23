# Android Hub dynamic DNS

CL-29, CL-30, CL-38 and FIX-07 cover Android's VPN broker, setup and retained Hub reconnects. Version 0.4.2 supports IPv4 DNS answers for **QUIC, L3 TUN, no root**. Numeric IPv4 and bracketed IPv6 remotes continue through the numeric path. Other carriers, TAP, paired endpoints and desktop daemon profiles keep their existing numeric endpoint requirements.

## Updating an existing phone

Edit the Hub profile's **Server Endpoint (host:port)** and save it. Keep the original QUIC carrier, TLS verification name, certificate or pin, server Noise key, VPN settings and identity. Reconnect once after editing. A change to the DNS A record takes effect on a future connection attempt, subject to resolver caching. Healthy sessions do not periodically disconnect for DNS refresh.

An operator with the existing numeric Hub client JSON can also export an Android link without changing that file. Use the existing profile name, TUN address, routes and DNS settings where applicable. The following example writes a **public** link and checks its syntax through stdin.

```sh
umask 077
l2tunnelctl hub share --config client-example.json --name example \
  --remote home.example.test:1195 > example.uri
l2tunnelctl hub import --uri - --check-only < example.uri
```

The encoded endpoint is `remote=home.example.test%3A1195`. The override affects only the link. The check performs no DNS lookup, enrollment, certificate verification or file creation. Normal CLI import into a numeric daemon profile still requires a literal address. Public links omit private credentials. Editing the existing phone profile is the simplest way to preserve its identity. Avoid replacing it with a new public enrollment. Treat links containing private material as secrets.

## Runtime and scope

The Android service retains the original hostname. The Rust owner requests a fresh address from the UID-checked broker on each setup, including manual and automatic reconnects. The broker accepts only the configured name and limits concurrent lookups. It considers Internet-capable non-VPN networks and avoids process-default DNS. Android 10 and newer request an A record without a local cache lookup. Older systems use network-bound platform resolution and its cache. Upstream DNS TTLs still apply. A lookup can retry twice during the service setup deadline. Lookup failure cannot select the previous address or change the TLS verification name. The effective address belongs only to that connection attempt.

The Android profile test covers import, edit, export, staging and key preservation. The Linux Android-wrapper test uses a disposable identity, two QUIC listeners on different loopback addresses, an initial lookup failure, manual reconnect, removal of staged trust data and automatic reconnect after listener shutdown. The Android instrumented broker test uses synthetic replies. These checks leave physical-device roaming and public DDNS propagation unqualified.
