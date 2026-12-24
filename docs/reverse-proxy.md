# Reverse proxy and TLS

MetalBear does not terminate TLS. A native install listens on loopback (`[server] listen = "127.0.0.1"`, port `2583`), and a reverse proxy in front of it does the TLS, forwards the requests and carries WebSocket upgrades for the firehose. This page gives a working configuration for Caddy and nginx, the TLS settings it uses, and how to check the result.

The examples assume the public hostname is `pds.example.com`, matching `public_url` in `config.example.toml`. Replace it with your own.

## What the proxy must do

- **Terminate TLS** with a certificate for the public hostname. TLS 1.2 is the minimum. TLS 1.3 is used where the client supports it.
- **Forward to `127.0.0.1:2583`**, the address MetalBear binds.
- **Carry WebSocket upgrades** for `com.atproto.sync.subscribeRepos`. Without them the firehose will not serve and the host will never federate.
- **Accept request bodies up to `blob_upload_bytes`** (5 MiB by default, `[limits]`). nginx refuses bodies over 1 MiB unless `client_max_body_size` is raised, so blob uploads fail with 413 by default. Caddy has no body limit by default.
- **Keep idle connections open longer than `ping_seconds`** (20 by default, `[firehose]`). A firehose connection sits idle between events. nginx's default `proxy_read_timeout` is 60 seconds, which is enough for the default keepalive.

## Client addresses and rate limits

By default MetalBear rate-limits by the address of the socket that connects to it. It does not read `X-Forwarded-For` or any other forwarded header. Behind a proxy, every client arrives from the proxy's address, so all clients share one `[limits] rate_limit` budget, and one busy client can use up the budget for everyone. The fixed per-route budgets, such as those for `createAccount` and `uploadBlob`, are shared in the same way.

To count each client separately, name the header your proxy sets to the real address:

```toml
[limits]
trusted_client_ip_header = "X-Real-IP"
```

or `METALBEAR_TRUSTED_CLIENT_IP_HEADER=X-Real-IP`. The header is then used for rate limits in place of the socket address. If the request has no such header, or it is empty, MetalBear falls back to the socket address. The value must be a plain HTTP header name, and MetalBear refuses to start on anything else.

This is only safe when both of these hold:

- **The proxy overwrites the header on every request.** The configuration below does this with `proxy_set_header X-Real-IP $remote_addr;`, which replaces any value a client sent. A proxy that only appends to the header, as `$proxy_add_x_forwarded_for` does, leaves the client's own first entry in place, and MetalBear reads the first entry of a list. Do not point `trusted_client_ip_header` at `X-Forwarded-For` unless the proxy replaces it.
- **Clients cannot reach MetalBear except through the proxy.** A native install listens on loopback by default, so this holds when nothing else forwards to its port. The container images are different: they set `METALBEAR_LISTEN=0.0.0.0`, so publish the port only where the proxy can reach it (for a proxy on the same host, `-p 127.0.0.1:2583:2583`; for a proxy in a container, a private network with no published port, with the proxy forwarding to the MetalBear container's name instead of `127.0.0.1`). With host networking there is no port to publish, so set `METALBEAR_LISTEN=127.0.0.1`. If a client can connect to MetalBear directly, it can send any address it likes.

Leave the setting empty unless both hold. Turning it on also changes what the AppView sees: MetalBear sends the address it uses as `X-Forwarded-For` on proxied AppView requests, so the AppView will see the real client address.

Without the setting, `rate_limit` in `[limits]` applies to the whole proxied site as one client. Size it for that.

## TLS settings

The protocol and cipher choices below follow the same rule. TLS 1.2 is the floor. TLS 1.3 is used where the client supports it. TLS 1.2 is only allowed with ECDHE key exchange, which gives forward secrecy, and static RSA key exchange is refused. TLS 1.0 and 1.1 are refused. Clients that speak only TLS 1.1 or older will fail to connect, and that is intended.

### Caddy

```caddyfile
pds.example.com {
	tls {
		protocols tls1.2 tls1.3
		ciphers TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
	}
	reverse_proxy 127.0.0.1:2583
}
```

Caddy obtains and renews the certificate itself. Its `reverse_proxy` handles WebSocket upgrades without extra configuration, which the table below does not cover.

To use `trusted_client_ip_header` with Caddy, set the header inside `reverse_proxy`. `header_up` replaces the value rather than appending to it:

```caddyfile
	reverse_proxy 127.0.0.1:2583 {
		header_up X-Real-IP {remote_host}
	}
```

### nginx

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

server {
    listen 443 ssl;
    http2 on;
    server_name pds.example.com;

    ssl_certificate     /etc/letsencrypt/live/pds.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/pds.example.com/privkey.pem;

    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;
    ssl_prefer_server_ciphers off;

    client_max_body_size 6m;

    location / {
        proxy_pass http://127.0.0.1:2583;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 120s;
    }
}
```

`client_max_body_size` is set just above the 5 MiB default `blob_upload_bytes`. If you raise `blob_upload_bytes`, raise this to match. nginx's cipher list applies to TLS 1.2 only, because OpenSSL fixes the TLS 1.3 suites.

## Checking the result

Test the public hostname from a machine outside the server. These checks use `openssl s_client`, which is always available. `testssl.sh` gives a fuller report if you have it.

```sh
# TLS 1.1 must be refused. Use a client that can still offer TLS 1.1: current
# OpenSSL builds cannot, so on macOS use /usr/bin/openssl (LibreSSL).
/usr/bin/openssl s_client -connect pds.example.com:443 -tls1_1 </dev/null

# TLS 1.2 and TLS 1.3 must both complete the handshake.
openssl s_client -connect pds.example.com:443 -tls1_2 </dev/null
openssl s_client -connect pds.example.com:443 -tls1_3 </dev/null

# A static RSA cipher must be refused under TLS 1.2.
openssl s_client -connect pds.example.com:443 -tls1_2 -cipher 'AES128-GCM-SHA256' </dev/null
```

The first and last commands must fail to connect. The middle two must report a negotiated protocol.

## Tested

The two main configuration blocks above, without the `X-Real-IP` line, were run on one macOS host, with these versions:

- Caddy 2.11.9
- nginx 1.31.10, built against OpenSSL 4.1.0
- Clients: OpenSSL 4.1.1 (Homebrew) and LibreSSL 3.3.6 (`/usr/bin/openssl`, needed for TLS 1.1)

The only changes made for the test were: the site address (`localhost:8443`, and `listen 8443` for nginx), the certificate source (a self-signed P-256 certificate in place of Let's Encrypt, and `issuer internal` for Caddy), and the backend (a stand-in on `127.0.0.1:2583` in place of MetalBear).

| Check | Caddy | nginx |
| --- | --- | --- |
| TLS 1.0 and TLS 1.1 refused (alert 70, protocol version) | yes | yes |
| TLS 1.2 handshake, ECDHE-ECDSA cipher | yes | yes |
| TLS 1.3 handshake | yes | yes |
| Static RSA cipher refused under TLS 1.2 (alert 40) | yes | yes |
| Request body of 5 MiB accepted | yes | yes |
| Request body of 7 MiB | accepted (no limit) | refused, 413 |
| nginx default limit, 5 MiB body (config without `client_max_body_size`) | not applicable | refused, 413 |
| WebSocket upgrade forwarded (101 through the proxy; 200 with the upgrade headers removed) | not run | yes |

Caddy's WebSocket upgrade was not run separately: Caddy's `reverse_proxy` forwards upgrades by default, and the stand-in did not exercise it.

Not tested, and this matters:

- ECDHE-RSA cipher suites. The test certificate was ECDSA, so they cannot negotiate here. Use an RSA certificate to check them.
- The public hostname, a real Let's Encrypt certificate, and `testssl.sh`.
- A live `subscribeRepos` firehose. The upgrade was checked against a stand-in that answers 101 only.
- Any MetalBear request behind the proxy, and the rate-limit behaviour described above.
- The `X-Real-IP` line added to the nginx configuration, and the Caddy `header_up` snippet, which were not in the tested run. Test `trusted_client_ip_header` against your proxy before you rely on it.
