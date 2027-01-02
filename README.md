# ngx-ja4print (`ngx_http_ssl_ja4print_module`)

A patchless third-party nginx HTTP module that computes **JA4 TLS client fingerprints** directly from raw ClientHello handshake messages and exposes them as nginx variables (for access logs, headers, routing, etc.).

This is an independent implementation of the JA4 TLS client fingerprint specification, distinct from FoxIO's JA4+ nginx module.

## Features

- **Patchless design**: Requires **no patches** to nginx or OpenSSL (uses public OpenSSL APIs only).
- **Accurate raw ClientHello parsing**: Captures raw ClientHello bytes via `SSL_CTX_set_msg_callback()` instead of `SSL_client_hello_get1_extensions_present()`, preserving GREASE-aware counts and extensions OpenSSL does not natively recognize (e.g., ALPS `0x44cd` / `0x4469`, ECH `0xfe0d`, custom extensions).
- **Zero post-ClientHello overhead**: Immediately detaches the per-connection message callback (`SSL_set_msg_callback(ssl, NULL)`) after the first ClientHello is captured.
- **Full protocol support**: Works across **HTTP/1.1**, **HTTP/2**, **HTTP/3 (QUIC)**, **ECH (Encrypted Client Hello)**, and multi-`server` **SNI** virtual hosts.
- **Static & dynamic module builds**: Supports both `--add-module` and `--add-dynamic-module`.
- **Clean-room implementation**: Implemented from scratch following only the BSD-3-Clause `FoxIO-LLC/ja4` `technical_details/JA4.md` specification.
- **Layered architecture**: The TLS ClientHello parser (`src/ja4_parser.c` / `src/ja4_parser.h`) has zero nginx dependency and is tested independently under ASan + UBSan.

## Requirements

- **nginx**: 1.31.11+ (built with `--with-http_ssl_module`, plus `--with-http_v2_module` and `--with-http_v3_module` as needed)
- **TLS library**:
  - **OpenSSL 4.1.1+** (HTTP/1.1, HTTP/2, HTTP/3 (QUIC), and ECH)
  - **OpenSSL 3.5+** (HTTP/1.1, HTTP/2, and HTTP/3 (QUIC) via `SSL_set_quic_tls_cbs`)
  - **LibreSSL 4.x** (HTTP/1.1, HTTP/2, and HTTP/3 (QUIC); ECH is not supported by LibreSSL)

## Building

### Static module (`--add-module`)

```sh
./configure \
  --with-http_ssl_module \
  --with-http_v2_module \
  --with-http_v3_module \
  --add-module=/path/to/ngx-ja4print
make -j"$(nproc)"
sudo make install
```

### Dynamic module (`--add-dynamic-module`)

```sh
./configure \
  --with-http_ssl_module \
  --with-http_v2_module \
  --with-http_v3_module \
  --add-dynamic-module=/path/to/ngx-ja4print
make -j"$(nproc)"
sudo make install
```

Then load the module at the top level of `nginx.conf`:

```nginx
load_module modules/ngx_http_ssl_ja4print_module.so;
```

### Building with `cubicdaiya/nginx-build`

Prepare `configure.sh` and `modules.json`:

```sh
cat > configure.sh <<'EOF'
#!/bin/sh
./configure \
  --sbin-path=/usr/sbin/nginx \
  --conf-path=/etc/nginx/nginx.conf \
  --with-http_ssl_module \
  --with-http_v2_module \
  --with-http_v3_module
EOF
chmod +x configure.sh

cat > modules.json <<'EOF'
[
  {
    "name": "ngx-ja4print",
    "form": "git",
    "url": "https://github.com/catatsuy/ngx-ja4print"
  }
]
EOF

nginx-build \
  -d work \
  -v 1.31.11 \
  -openssl \
  -opensslversion 4.1.1 \
  -c configure.sh \
  -m modules.json
```

For a dynamic build, add `"dynamic": true` to the entry in `modules.json` (and for a local checkout, use `"form": "local"` with `"url": "/path/to/ngx-ja4print"`).

## Directives

### `ssl_ja4print`

- **Syntax**: `ssl_ja4print on | off;`
- **Default**: `ssl_ja4print off;`
- **Context**: `http`, `server`

Enables or disables JA4 fingerprint capture and variable output for the `http` or `server` scope.

To prevent silent misconfiguration, `nginx -t` (and startup) fails with an `[emerg]` error if any `$ssl_ja4print*` variable is referenced in the configuration while `ssl_ja4print on;` is not enabled in any `server` (or `http`) block. When at least one `server` enables `ssl_ja4print on;`, sharing a common `http`-level `log_format` with plain HTTP servers or `ssl_ja4print off;` servers works normally (those servers evaluate `$ssl_ja4print*` to empty).

When multiple `server` blocks share a listening address via SNI or ECH, enabling `ssl_ja4print on;` on any non-default `server` automatically hooks the listening address's `default_server` `SSL_CTX` so ClientHello capture works before SNI/ECH server selection, while each `server` block still respects its own `ssl_ja4print on | off;` setting when variables are evaluated.

## Variables

| Variable | Description | Example |
|---|---|---|
| `$ssl_ja4print` | Standard JA4 fingerprint (sorted ciphers & extensions, truncated SHA-256) | `t13d1516h2_8daaf6152771_e5627efa2ab1` |
| `$ssl_ja4print_r` | Sorted raw format (for debugging / Wireshark comparison) | `t13d1516h2_002f,0035,..._0005,000a,..._0403,0804,...` |
| `$ssl_ja4print_o` | Original wire order, hashed (includes SNI `0000` and ALPN `0010` per spec) | `t13d1516h2_acb858a92679_18f69afefd3d` |
| `$ssl_ja4print_ro` | Original wire order, raw format | `t13d1516h2_1301,1302,..._001b,0000,..._0403,0804,...` |

On plain HTTP connections, when `ssl_ja4print off;`, or if ClientHello could not be parsed, these variables evaluate to empty (`""` with `log_format ... escape=json`, or `-` in default nginx `log_format`).

Following the JA4 specification, the SNI marker is `d` when the SNI extension is present and `i` when it is absent, regardless of the extension value.

## Configuration Example (JSON Access Log)

```nginx
http {
    log_format json escape=json
        '{"time":"$time_iso8601",'
        '"remote_addr":"$remote_addr",'
        '"forwarded_for":"$http_x_forwarded_for",'
        '"request":"$request",'
        '"status":$status,'
        '"body_bytes_sent":$body_bytes_sent,'
        '"protocol":"$server_protocol",'
        '"sni":"$ssl_server_name",'
        '"ech_status":"$ssl_ech_status",'
        '"ech_outer":"$ssl_ech_outer_server_name",'
        '"session_reused":"$ssl_session_reused",'
        '"ja4":"$ssl_ja4print"}';

    access_log /var/log/nginx/access.log json;

    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ech_file /etc/nginx/ech/ech.pem;
    ssl_ja4print on;

    server {
        listen 443 ssl default_server;
        listen 443 quic reuseport default_server;
        http2 on;
        http3 on;
        server_name public.example.com;

        ssl_certificate     /etc/nginx/certs/public.crt;
        ssl_certificate_key /etc/nginx/certs/public.key;

        add_header Alt-Svc 'h3=":443"; ma=86400';

        location / {
            return 200 "ok\n";
        }
    }

    server {
        listen 443 ssl;
        listen 443 quic;
        http2 on;
        http3 on;
        server_name secret.example.com;

        ssl_certificate     /etc/nginx/certs/secret.crt;
        ssl_certificate_key /etc/nginx/certs/secret.key;

        location / {
            return 200 "ok\n";
        }
    }
}
```

## Behavior & Limitations

### HTTP/3 (QUIC)

- With OpenSSL 3.5+ / 4.1.1+, nginx uses `NGX_QUIC_OPENSSL_API` (`SSL_set_quic_tls_cbs()`). OpenSSL delivers the reassembled QUIC ClientHello to `msg_callback` with `write_p == 0`, `SSL3_RT_HANDSHAKE`, and `SSL3_MT_CLIENT_HELLO`, identical to TCP TLS.
- Transport detection sets `ja4_a[0]` to `q` for QUIC connections (detected via `c->type == SOCK_DGRAM` in `msg_callback` and cross-checked with `r->connection->quic != NULL` during variable evaluation) and `t` for TCP TLS.
- **OpenSSL < 3.5 limitation**: Older OpenSSL releases lack `SSL_set_quic_tls_cbs()` and force nginx into `NGX_QUIC_OPENSSL_COMPAT`, which installs its own `SSL_set_msg_callback()` and overrides `SSL_CTX_set_msg_callback()` on QUIC connections. HTTP/3 JA4 requires OpenSSL 3.5+ / 4.x.

### ECH (Encrypted Client Hello)

- In ECH shared-mode (`ssl_ech_file` configured on nginx), OpenSSL 4.1.1 invokes `msg_callback` once for the **wire Outer ClientHello** before decrypting the Inner ClientHello internally. OpenSSL's public API does not expose raw decrypted Inner ClientHello bytes.
- Accordingly, `$ssl_ja4print*` reflects the **Outer ClientHello** seen on the wire (including the `0xfe0d` ECH extension), which matches passive network observers such as Wireshark and WAFs.
- If a client omits Outer SNI (`no_outer_sni`), `ja4_a[3]` is `i` per the Outer ClientHello wire bytes. Logging nginx's built-in `$ssl_ech_status` and `$ssl_ech_outer_server_name` alongside `$ssl_ja4print` makes ECH state unambiguous in access logs.
- On HelloRetryRequest (HRR), detaching `msg_callback` immediately after ClientHello #1 preserves the initial ClientHello fingerprint and avoids per-record callback overhead for the rest of the connection.
- In ECH split-mode backend deployments (`$ssl_ech_status = BACKEND`), the wire ClientHello is the Inner ClientHello, so `$ssl_ja4print*` fingerprints it directly.

### TLS 1.3 PSK Session Resumption

- Each new TLS 1.3 connection (even when resuming via PSK, `$ssl_session_reused = r`) sends a fresh ClientHello, so `msg_callback` captures it accurately.
- Because a resumed TLS 1.3 ClientHello includes the `pre_shared_key` extension (`0x0029`), the extension count increases by 1 and `ja4_c` differs from the initial full handshake (e.g., `t13d0310h1_55b375c5d22e_6bcdba30a371` on full handshake vs. `t13d0311h1_55b375c5d22e_8540a30f7e13` on PSK resumption with `0029` added).
- Multiplexed requests on the same HTTP/2 or HTTP/3 connection reuse the cached 36-byte JA4 string via the connection's `SSL` ex_data without recomputing SHA-256. The parsed data is owned by nginx's connection pool, not by a process-global OpenSSL free callback, so dynamic modules can be unloaded on reload safely.

### Callback Ownership Note

- OpenSSL's public API does not provide `SSL_CTX_get_msg_callback()`, so `ssl_ja4print on;` assumes no other third-party module installs a competing `SSL_CTX_set_msg_callback()` on the same `SSL_CTX`. When `ssl_ja4print off;` across all servers on a listener, this module does not touch `SSL_CTX_set_msg_callback()`.

## Testing & Formatting

Unit tests (`src/ja4_parser.c` with AddressSanitizer & UndefinedBehaviorSanitizer):

```sh
make test
```

Fuzz the raw ClientHello parser and all fingerprint formats with Clang/libFuzzer, ASan and UBSan (requires Clang's sanitizer runtime and Python 3; default duration 30 seconds):

```sh
make fuzz
# Optional longer run:
make fuzz FUZZ_SECONDS=300
```

Code style check (Google Style Guide via `clang-format`):

```sh
make format-check
```

End-to-end tests (HTTP/1.1, HTTP/2, HTTP/3, ECH, SNI, PSK resumption, plain HTTP, reload, dynamic module unload/reload, JSON log):

```sh
NGINX_BIN=/path/to/nginx \
OPENSSL_PREFIX=/path/to/openssl \
  ./tests/e2e/run_e2e.sh
```

The CI matrix tests static and dynamic builds against the latest OpenSSL release, the latest OpenSSL LTS series, and LibreSSL. For LibreSSL, CI builds the QUIC client with the runner's OpenSSL and passes it as `QUIC_CLIENT_BIN` to exercise HTTP/3. Set `REQUIRE_HTTP3=1` to make a missing QUIC client a test failure rather than a skip.

OpenSSL LTS series changes are tracked by Renovate using OpenSSL's official [release metadata](https://github.com/openssl/release-metadata), and LTS patch releases are tracked independently from the latest OpenSSL release.

## Specification Reference

- JA4 Technical Specification (`technical_details/JA4.md`, BSD-3-Clause): https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.