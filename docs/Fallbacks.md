# Routing and fallbacks

Every client connection is routed through the first tier that works. Tiers that
are not configured are skipped entirely.

```
direct WS to the DC              ← default
  ↓ Cloudflare Worker            ← --cf-worker-domain
  ↓ Cloudflare proxy             ← --cf-domain / --default-domains
  ↓ upstream MTProto proxy       ← --mtproto-proxy
  ↓ direct TCP :443              ← last resort
```

Domain fronting is a modifier on the direct-WS tier rather than a tier of its
own; the whole order can also be [pinned per traffic class](#pinning-the-tier-order-per-traffic-class).

A small pool of pre-connected WebSocket connections is kept per DC
(`--pool-size`) so later clients skip the handshake latency.

## Transparent mode

`--transparent` uses this same ladder for intercepted Telegram connections.
An unpinned connection can try TCP first when a recent MTProto probe confirmed
that exact destination IP and port. The proxy waits up to two seconds for the
first TCP response once it starts forwarding the request. Before that response
it can carry up to 4 KiB of already-read client data into the normal ladder.
Once a response arrives or the buffer fills, the stream continues over TCP.
The terminal TCP route also uses the original destination and is used only
when that connection has yet to try TCP.

The early TCP attempt is available to unpinned traffic. Pins apply in their
listed order and `tcp` remains terminal. For a stream whose DC class is
unknown, both classes must allow TCP for the stream to go to its original
destination. For a bare transparent configuration the community CF pool
supplies fallback candidates. Configured Worker, CF proxy and MTProto proxy
settings use the usual ladder. Probes rank community domains separately by
DC and media class. Explicit domain order and `--cf-balance` take priority.

See [OpenWrt and Linux setup](OpenWrtPackage.md#transparent-telegram).

## Pinning the tier order per traffic class

Every client handshake says whether it wants a **media DC** (negative DC index)
— where Telegram clients already put photo/video/file transfers — or not.
`--pinned-upstream` pins the tier order for both classes as a comma-separated
list tried in the order given; `--pinned-media-upstream` overrides it for media
connections only:

| Name | Tier |
|---|---|
| `ws` | direct WebSocket (needs a `--dc-ip` target for the DC) |
| `cfworker` | Cloudflare Worker tunnel (`--cf-worker-domain`) |
| `cfproxy` | Cloudflare proxy (`--cf-domain` / `--default-domains`) |
| `mtproto` | upstream MTProto proxy (`--mtproto-proxy`) |
| `tcp` | raw TCP :443 to the DC |

```bash
# Media transfers over raw TCP only; everything else keeps the default ladder
tg-ws-proxy --pinned-media-upstream tcp

# Control traffic pinned to upstream MTProto proxies, media to the CF proxy
tg-ws-proxy --pinned-upstream mtproto --pinned-media-upstream cf

# Both classes over Tor via a SOCKS outbound proxy — the pins only pick tiers,
# the outbound proxy applies to every tier alike
tg-ws-proxy --outbound-proxy socks5h://127.0.0.1:9050 \
            --pinned-upstream tcp --pinned-media-upstream ws
```

Pin semantics:

- The listed order **is** the fallback chain: a tier that fails (connect
  error, cooldown) hands over to the next tier listed, with the same pool,
  cooldown and fronting behavior each tier has in the default ladder.
  Unpinned classes keep the default order above.
- A pin naming `cfworker`, `cfproxy` or `mtproto` with nothing configured
  behind it refuses to start (`--cf-worker-domain` / `--cf-domain` /
  `--default-domains` / `--mtproto-proxy`), because that class would
  otherwise drop every connection at runtime. `ws` is judged per connection
  instead — it is skipped with a log line for a DC without a `--dc-ip`
  target, since availability differs per DC.
- When every listed tier fails, the connection is **dropped** — the tiers
  left out are not quietly re-added as fallbacks. That is deliberate: if you
  pinned media to raw TCP so bulk transfers leave from a particular egress,
  silently rerouting them through Cloudflare on a bad day would undo the
  reason for the pin. List more tiers (or `tcp` last) if you want fallback
  breadth instead.
- `tcp` is terminal: the raw-TCP upstream is chosen without probing (the
  connect happens in the bridge), so anything listed after it is never
  reached — startup warns about a pin that does this.
- Pool warm-up is skipped for a class pinned without `ws`, since its bucket
  can never be used.

Note the split is by *connection*, not by individual packet: the proxy cannot
see inside the MTProto session, so "media" means "a connection to a media DC",
which is where Telegram clients put bulk transfers anyway.

## Cloudflare Proxy

When Telegram's IP ranges are blocked by your ISP, you can route WebSocket
traffic through Cloudflare using `--cf-domain`. This requires only a domain
name — no server-side component.

```bash
# Use your own Cloudflare-proxied domain
tg-ws-proxy --cf-domain yourdomain.com

# Multiple domains (tried in order, first has highest priority)
tg-ws-proxy --cf-domain primary.net,backup.com

# Multiple domains with round-robin load balancing
tg-ws-proxy --cf-domain primary.net,backup.com --cf-balance

# CF-only mode: omit --dc-ip so CF proxy handles all DCs
tg-ws-proxy --cf-domain yourdomain.com

# CF-first: pin the CF tiers in front of the default ladder
tg-ws-proxy --dc-ip 2:149.154.167.220 --cf-domain yourdomain.com \
            --pinned-upstream cfproxy,ws,tcp

# Or via environment variable
TG_CF_DOMAIN=yourdomain.com tg-ws-proxy
```

Media connections in the `cfproxy` tier prefer multiplexed HTTP/2 POST requests
to `/api`, falling back to WebSocket when HTTP/2 setup fails. Disable this with
`--no-h2` / `TG_NO_H2=true`; `--cf-disable-tls` also keeps WebSocket. This does
not change tier order. See [HTTP/2 media multiplexing](CfProxy.md#http2-media-multiplexing).

`--ip-preference ipv4` (the default) tries IPv4 first; `--ip-preference ipv6`
tries IPv6 first when DNS returns both families. The outbound connector uses
staggered Happy Eyeballs attempts, so an unavailable preferred route does not
consume the entire connection timeout before the other family is attempted.
`--ipv6-enabled false` is a separate strict switch: it removes IPv6 DNS results,
Cloudflare edge addresses and explicit IPv6 DC targets from consideration.

Numeric `--dc-ip` overrides do not perform DNS. To make both families available
for a particular DC, add repeated overrides, one IPv4 and one IPv6. The chosen
family follows `--ip-preference`; a direct IPv6 target also needs a local IPv6
route. If an outbound proxy is used, it may provide its own route. HTTP CONNECT
and SOCKS5H with remote DNS let the remote proxy choose the destination family
while IPv6 is enabled. With strict IPv6 disabled, the destination is resolved
locally and sent as an IPv4 literal instead. A configured Linux outbound mark
leaves route selection to the marked TCP socket.

A `--dc-ip` address whose TCP connect *times out* is stepped over for
`--ip-fail-cooldown` seconds (default one hour) whenever a fallback tier is
configured, instead of costing every later connection another connect timeout.
A refused or redirected connection does not count — only a timeout, which is
what a DPI-blocked address looks like, and only at the full connect timeout
(not the short probe a DC in cooldown gets).

Stepped over, not written off: if every fallback tier is also failing, the
address is re-probed rather than leaving the client on raw TCP for the rest of
the window, and the first direct connect that succeeds clears the cooldown.

When the window runs out, no client is sent to find out whether the address is
back. A background probe dials it first, and clients keep stepping over it
until that probe answers. If the address responds at all, the cooldown is
cleared. If it times out again, a new window starts. Before 2.5.7, the first
client after the window paid the full connect timeout, which is longer than
Telegram's own proxy check waits.

Every connection retries every configured CF domain fresh — a failure isn't
remembered across connections (matching upstream tg-ws-proxy), so one flaky
domain can never block the others, or the whole DC, from being tried.

### `--cf-disable-tls` — plaintext Cloudflare transport

This also disables HTTP/2 media multiplexing: Cloudflare's client-facing
HTTP/2 endpoint requires TLS, so plaintext connections use WebSocket over
HTTP/1.1. See [why h2c is not used](CfProxy.md#http2-media-multiplexing).

If a TLS-intercepting middlebox breaks the WebSocket upgrade to Cloudflare,
`--cf-disable-tls` makes both Cloudflare tiers use `ws://` on port 80 instead of
`wss://` on port 443:

```bash
tg-ws-proxy --cf-domain yourdomain.com --cf-disable-tls
# Equivalent environment variable:
TG_CF_DISABLE_TLS=true tg-ws-proxy --cf-domain yourdomain.com
```

This does not affect direct WebSocket connections to Telegram, which always use
TLS. The obfuscated MTProto stream itself is on the wire unencrypted: every
frame's `auth_key_id` is readable and the obfuscation layer is recoverable from
captured bytes (#123), so each connection through these tiers is identifiable.
Acceptable for media traffic; not for text — the proxy prints a warning at
startup whenever a configured CF tier can carry connections over plaintext.

To keep TLS as the first choice, enable `--cf-http-fallback` or
`TG_CF_HTTP_FALLBACK=true`. After a Cloudflare proxy WebSocket connection
times out on port 443, the proxy retries the same hostname on port 80.
Certificate failures, redirects and HTTP errors do not trigger this retry.
The option applies to `--cf-domain` and `--default-domains`, including
`--check` and pool refills. Worker and direct Telegram connections retain
their configured transports. Each plaintext retry exposes the same metadata
described above. The fallback is off by default. On OpenWrt, select the desired mode under
**Routing → Cloudflare transport** in LuCI and click **Save & Apply**.

### `--cf-ip` — preferred Cloudflare edges

Cloudflare normally resolves each `kws{N}` / Worker hostname to an anycast
edge selected by DNS. On networks where that assigned edge is slow or blocked,
`--cf-ip` can pin both Cloudflare tiers to one or more tested edge addresses:

```bash
# IPv4 and IPv6; comma-separated or repeat the flag
tg-ws-proxy --cf-domain example.net \
  --cf-ip 104.16.1.1,104.17.2.2,2606:4700::1

# The same preferred edges also apply to Workers
tg-ws-proxy --cf-worker-domain worker.example.dev \
  --cf-ip 104.16.1.1 --cf-ip 2606:4700::1
```

The list is global, not per DC: these addresses select the **Cloudflare edge**,
not the Telegram backend. The original hostname remains the TLS SNI and HTTP
`Host`, so its certificate and Cloudflare routing still select the correct
`kws{N}` record or Worker. Each logical connection rotates which IP gets first
chance, then tries every configured address before declaring that hostname
failed. While the list is set, CF connections never fall back to DNS; remove
`--cf-ip` to restore normal DNS/anycast selection.

This affects only the CF proxy and CF Worker tiers. Direct WS (`--dc-ip`),
upstream MTProto proxies, and raw TCP fallback keep their existing targets.
When `--outbound-proxy` is also set, its CONNECT/SOCKS destination is the
selected CF IP rather than the hostname; SNI/Host remain unchanged.

### `--cf-balance` — round-robin load balancing

When multiple `--cf-domain` values are given, connections normally always start
with the first domain. Adding `--cf-balance` distributes connections evenly
across all configured CF domains using round-robin selection:

```bash
tg-ws-proxy --cf-domain d1.example.com,d2.example.com,d3.example.com --cf-balance
# connection 0 → tries d1, then d2, then d3
# connection 1 → tries d2, then d3, then d1
# connection 2 → tries d3, then d1, then d2
```

The remaining domains still serve as ordered fallbacks if the primary one
fails, so resilience is unchanged. Has no effect when only one CF domain is
configured. Can be combined with a CF-first pin:

```bash
# Round-robin CF load balancing, tried before direct WS
tg-ws-proxy --cf-domain d1.example.com,d2.example.com --cf-balance \
            --dc-ip 2:149.154.167.220 \
            --pinned-upstream cfproxy,ws,tcp
```

### One-time domain setup

Do this in the Cloudflare dashboard:

1. In **SSL/TLS → Overview** set mode to **Flexible**.
2. In **DNS → Records** add these proxied (`🔶`) A records:

   | Name      | IPv4 address      |
   |-----------|-------------------|
   | `kws1`    | `149.154.175.50`  |
   | `kws2`    | `149.154.167.51`  |
   | `kws3`    | `149.154.175.100` |
   | `kws4`    | `149.154.167.91`  |
   | `kws5`    | `149.154.171.5`   |
   | `kws203`  | `91.105.192.100`  |

See [CfProxy.md](CfProxy.md) for full instructions.

## Cloudflare Worker

Cloudflare Worker mode is an alternative to `--cf-domain` when you do not own a
domain. Deploy the Worker script from [CfWorker.md](CfWorker.md), copy its
`*.workers.dev` domain, and pass it to the proxy:

```bash
tg-ws-proxy --cf-worker-domain random-symbols-1234.username.workers.dev
```

Multiple Worker domains are supported (comma-separated or repeated flag).
With `--cf-balance`, each new connection starts from a different Worker and
falls back to the remaining Workers if the first one fails. When a Worker
returns HTTP 429, the proxy pauses new connections to that hostname across all
DCs, including background pool refills. A numeric `Retry-After` sets the pause
in seconds (up to 24 hours). Otherwise the proxy retries at midnight UTC.

```bash
tg-ws-proxy --cf-worker-domain w1.user.workers.dev,w2.user.workers.dev --cf-balance
```

`--cf-disable-tls` also applies to Worker connections.

Or via environment variable:

```bash
TG_CF_WORKER_DOMAIN=random-symbols-1234.username.workers.dev tg-ws-proxy
```

The Worker accepts an outer WebSocket connection from `tg-ws-proxy-rs`, opens a
raw TCP connection to the selected Telegram DC IP, and forwards WebSocket
message payloads as TCP bytes:

```
tg-ws-proxy-rs → wss://<worker>/apiws?dst=<dc-ip>&dc=<dc>&media=<0|1>
Cloudflare Worker → TCP <dc-ip>:443
```

For DCs with a configured direct WebSocket target, direct WS is tried first and
the Worker is used only after that path fails. For DCs without a direct WS
target, the Worker is tried before the regular Cloudflare proxy/default domains
and the remaining fallbacks.

## Default domains

Use `--default-domains` to enable the small, fixed Cloudflare-proxy domain list
embedded in this fork's executable. The list is reviewed as source code and
changes only when the operator installs a newer binary. It is not downloaded
from GitHub and is never refreshed in the background.

```bash
# Enable the locally embedded list
tg-ws-proxy --default-domains

# Combine it with your own domain (explicit domains are tried first)
tg-ws-proxy --cf-domain yourdomain.com --default-domains

# Test the embedded domains before starting the proxy
tg-ws-proxy --default-domains --check
```

The Rust CLI enables community domains with `--default-domains`. To diagnose a
difference between clients, run the check above, then start with the same
routing flags and `--verbose` and connect from Telegram. The startup banner
shows which routes are configured. Remove the proxy secret and connection link
before sharing logs.

Or via environment variable:

```bash
TG_DEFAULT_DOMAINS=true tg-ws-proxy
```

The 20 embedded entries are the reviewed domain set that was previously
loaded from the community list. No runtime code requests `cfproxy-domains.txt`,
accesses the Flowseal GitHub repository, or downloads route configuration. A
domain can be added or removed only by editing the reviewed source list and
building a new binary.

For long-term reliability and control, use your own Cloudflare zone instead
(see [CfProxy.md](CfProxy.md)).

> **Note:** These are community-maintained domains; availability and ownership
> can change. They are not operated by Cloudflare merely because they are
> fronted through Cloudflare infrastructure.

## Outbound IP family

`--ip-preference ipv4` (the default) starts with IPv4. Set
`--ip-preference ipv6` to start with IPv6. When the local resolver returns
addresses in both families, the connector uses a staggered Happy-Eyeballs
strategy: it starts with the preferred family and gives the other family a
chance shortly afterwards instead of waiting for a black-holed route to consume
the entire connection timeout. The other family remains a fallback unless
IPv6 is disabled. This ordering applies to DNS answers and configured
Cloudflare edge IPs. The built-in direct Telegram WebSocket bootstrap targets
are static IPv4 addresses; to enable IPv6 for a direct DC route, configure both
addresses for that DC with repeated `--dc-ip` options (or multiple LuCI DC
override entries). For example, use the actual IPv4 and IPv6 endpoints for the
same DC rather than the documentation-only address below:

```bash
--dc-ip 2:149.154.167.220 --dc-ip 2:2001:db8::1
```

The preference selects the IPv6 entry first when a local IPv6 route exists;
otherwise it selects the IPv4 entry. Replace `2001:db8::1` with the actual
IPv6 address for the Telegram endpoint you intend to use.

`--ipv6-enabled false` is the strict IPv6-off switch. It removes IPv6 DNS
candidates, rejects explicit IPv6 destinations, filters configured Cloudflare
edge IPs, and overrides remote DNS for HTTP CONNECT and SOCKS5H by resolving
the destination locally and sending an IPv4 literal. Set it back to `true` to
allow IPv6. These options are also available as `TG_IP_PREFERENCE` and
`TG_IPV6_ENABLED` environment variables.

When IPv6 is allowed, HTTP CONNECT and SOCKS5H proxies may resolve the final
destination remotely. In those modes the remote proxy chooses the destination
family, so `--ip-preference` controls the connection from this program to the
proxy but cannot dictate the proxy's own DNS result. The strict IPv6-off switch
still prevents IPv6 at the destination by forcing local IPv4 resolution.

## Domain fronting

On networks where SNI-based DPI blocks Telegram, **domain fronting** presents
an unrelated, presumably-unblocked domain as the TLS SNI while still connecting
to the real Telegram DC IP and using the real DC domain as the HTTP `Host`.
DPI that filters by SNI sees the fronted name; the actual (TLS-encrypted)
request still reaches Telegram normally.

```bash
tg-ws-proxy --dc-ip 2:149.154.167.220 --fronting-domain sprinthost.ru
```

**Only takes effect when `--dc-ip` is configured for a DC** — this matches
upstream tg-ws-proxy exactly: fronting is purely a direct-connection technique
and is never applied to CF proxy, CF Worker, or upstream MTProto proxy
connections. If you rely solely on `--cf-domain`/`--default-domains` — the
common way to route around a block, and what suppresses the built-in `--dc-ip`
default — `--fronting-domain` has no effect, by design. Upstream's own guidance
for a network that blocks Telegram's IPs outright (where fronting can't help
either, since it still needs a real TCP connection to that IP) is to leave
`--dc-ip` unset entirely.

Disabled unless `--fronting-domain` is set. When set, fronting is
**unconditional**: every direct-WebSocket attempt — including pool pre-connects
— starts with the fronted SNI. An earlier version fronted reactively (real SNI
first, fronted retry after a timeout), which never worked on networks that
RST the real `telegram.org` SNI on sight: the leak happened before the retry
could help (#111). If a fronted attempt fails, it counts as a normal direct-WS
failure (`--ws-fail-cooldown`) and the ladder moves on.

> **Note:** TLS certificate verification is unconditionally skipped on
> fronted connections, regardless of `--danger-accept-invalid-certs` — the
> real Telegram certificate can never match a fronted SNI, so hostname
> verification would always fail. This is inherent to the technique, not a
> bug, and only applies to the direct-WS path (not CF proxy/Worker
> connections).

## Upstream MTProto proxy fallback

When WebSocket connections to Telegram are blocked, the proxy can route traffic
through an external MTProto proxy before falling back to direct TCP.

Pass one or more `--mtproto-proxy HOST:PORT:SECRET` flags (or a comma-separated
list in `TG_MTPROTO_PROXY`). Proxies are tried in the order given; if one fails
it enters a 60-second cooldown so subsequent connections skip it without delay.

```bash
# Padded-intermediate proxy (dd prefix)
tg-ws-proxy --mtproto-proxy proxy.example.com:443:ddabcdef1234567890abcdef1234567890

# FakeTLS proxy (ee prefix — domain-fronting transport)
tg-ws-proxy --mtproto-proxy proxy.example.com:443:ee<32-hex-key><hex-encoded-hostname>

# Multiple proxies (tried in order until one succeeds)
tg-ws-proxy \
  --mtproto-proxy proxy.example.com:443:ddabcdef1234567890abcdef1234567890 \
  --mtproto-proxy other.example.net:8888:dddeadbeef01234567deadbeef01234567

# Or via environment variable (comma-separated)
TG_MTPROTO_PROXY="proxy.example.com:443:ddabcdef1234...,other.example.net:8888:dddeadbeef..." tg-ws-proxy
```

> **ℹ️ Secret format — pass the secret exactly as shown in the `tg://proxy` link**
>
> Public MTProto proxies advertise secrets with a 1-byte prefix that tells the
> proxy which transport mode to use. **Copy the full secret as-is — prefix included:**
>
> | Prefix | Meaning | Example |
> |--------|---------|---------|
> | `dd` | Padded-intermediate transport | `ddabcdef1234567890abcdef1234567890` |
> | `ee` | FakeTLS (domain-fronting) transport | `ee` + 32 hex key chars + hex-encoded hostname |
> | *(none)* | Plain transport (legacy, 32 hex chars) | `abcdef1234567890abcdef1234567890` |
>
> In the `tg://proxy?server=...&secret=` link the `secret=` value already
> contains the correct prefix. Copy everything after `secret=` and pass it
> directly to `--mtproto-proxy`.

## Inbound FakeTLS listener

This one is about the *client-facing* side rather than a fallback tier. For
public home servers where DPI blocks raw inbound MTProto, enable inbound
FakeTLS:

```bash
tg-ws-proxy --host 0.0.0.0 --port 443 --listen-faketls-domain www.yandex.ru
```

This changes only the client-facing transport:

```
Telegram client → ee FakeTLS → tg-ws-proxy-rs → WSS/TLS → kws*.web.telegram.org
```

The proxy accepts the TLS ClientHello, validates the FakeTLS HMAC, sends a
synthetic TLS ServerHello, unwraps TLS Application Data records, and then passes
the recovered MTProto init into the existing WebSocket backend path.

Keep the client and proxy clocks within 120 seconds of each other. The
listener checks the signed timestamp and rejects repeated client randoms
for up to 241 seconds. The oldest entries are evicted when the cache reaches
`--faketls-replay-cache-size` (default 4096).

By default the listener closes connections with rejected hellos.
`--faketls-mask` instead forwards them through the outbound connector to the
configured site's port 443. Each such connection needs an additional socket
and two 16 KiB buffers. Choose a domain that does not point back to the
listener.

## Outbound proxy

If the host running tg-ws-proxy-rs can reach the internet only through another
proxy, route all outgoing connections through `--outbound-proxy`:

```bash
tg-ws-proxy --outbound-proxy http://user:pass@192.168.1.1:3128
tg-ws-proxy --outbound-proxy socks5://user:pass@192.168.1.1:1080
tg-ws-proxy --outbound-proxy socks5h://user:pass@192.168.1.1:1080
```

`socks5://` resolves hostnames locally before sending the CONNECT request.
`socks5h://` sends the hostname to the SOCKS proxy and lets it resolve DNS
remotely. The setting applies to direct Telegram WS, Cloudflare proxy,
Cloudflare Worker, upstream MTProto proxies, direct TCP fallback, `--check`,
and the locally bundled `--default-domains` list.

The same setting can be supplied through `TG_OUTBOUND_PROXY`. If it is not set,
standard `HTTPS_PROXY`, `ALL_PROXY`, `HTTP_PROXY` variables are used in that
order. `https://` proxy URLs from those standard environment variables are
ignored when a later supported fallback exists; an explicit
`--outbound-proxy https://...` remains an error.

Use `TG_OUTBOUND_PROXY=direct` (also accepts `none` or `off`) or
`--no-outbound-proxy` to disable environment proxy discovery explicitly. Use
`--no-proxy` / `TG_NO_PROXY` / `NO_PROXY` to bypass the proxy for specific
hosts. The bypass list follows standard `NO_PROXY` domain semantics: bare domain
entries such as `example.com` may match both `example.com` and subdomains such
as `api.example.com`. It also accepts `*`, suffix entries such as
`.example.com` or `*.example.com`, IP/CIDR entries such as `127.0.0.0/8`, and
bracketed IPv6 entries. Host and IP entries may include a port, for example
`example.com:443` or `[2001:db8::1]:443`; when a port is present, only that
target port bypasses the proxy.

```bash
TG_OUTBOUND_PROXY=socks5h://user:pass@192.168.1.1:1080 \
TG_NO_PROXY=localhost,127.0.0.1,127.0.0.0/8,.lan,example.com:443 \
tg-ws-proxy
```
