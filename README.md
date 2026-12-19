# Is your TLS connection actually post-quantum?

A hybrid key exchange at the edge answers one question. What happened between the proxy and the origin? This lab makes two requests look identical from the client side while changing the second connection.

**Try it first.** Serve the included recording from the repository root.

```sh
python3 -m http.server 8000 --bind 127.0.0.1 --directory docs
```

Open http://127.0.0.1:8000/ and select **Both hybrid**. Watch the origin group change while the first hop stays the same. The static viewer reads [recorded measurements](docs/results.json). It has no access to your TLS session. The docs directory can be served directly by GitHub Pages.

## What travels where

```text
C browser surrogate ── TLS 1.3 ──▶ Python proxy ── TLS 1.3 ──▶ Python origin
  verifies localhost                decrypts GET               serves /proof
                                    starts C client
                                    verifies localhost
```

The proxy reads the exact HTTP request, sends it through a fresh client process, checks the full response, then returns those bytes to the first client. Both clients require a trusted certificate and hostname match. Each invocation uses one temporary CA and one localhost leaf across both servers and all ten requests. Reusing a leaf isolates the group change in this fixture. Real services should manage their identities separately.

* **Key agreement** uses X25519 alone or X25519 combined with ML-KEM-768. Each client offers exactly one group to isolate the difference. This experiment cannot describe fallback behavior or general client capabilities.
* **Authentication** uses classical ECDSA P-256 certificates in both scenarios. The proxy can read the plaintext even with two hybrid exchanges.
* **Bulk encryption** uses TLS_AES_256_GCM_SHA384 throughout. Neither that suite nor an HTTP 200 identifies the selected group.

## Reproduce the measurement

Use Linux, CPython 3.11+ linked to OpenSSL 3.5+, a C compiler, and matching OpenSSL 3.5+ headers and libraries for the client. Use maintained patch releases. On Debian 13 the packages are gcc, libc6-dev, openssl, libssl-dev and python3. No Python packages are required for the lab.

```sh
openssl list -tls-groups | grep -w X25519MLKEM768
python3 -c 'import ssl; print(ssl.OPENSSL_VERSION)'
python3 -m unittest -v
python3 lab.py
```

The last command compiles client.c in a temporary directory and replaces docs/results.json after all checks pass. Only ephemeral IPv4 loopback ports are used. No system trust changes, traffic capture, key logging or remote test targets. Temporary files are cleaned up on normal exit. The fixed HTTP parser and one-shot listeners are for this fixture only.

The tests reject a truncated Hello and a trusted certificate presented for the wrong hostname. The live run checks both negotiated groups, both ciphers, chain and name verification, exact GET and HTTP 200 response, RFC share sizes, repeatability and an unchanged first hop. CI runs these checks in Debian 13. To exercise the viewer with an existing Playwright Python installation and Chromium, keep the docs server running and run `python3 smoke.py` in another terminal.

## How to read the recording

Each row below represents five fresh requests per scenario. All five measurements matched within each scenario. The first hop matched the hybrid row across all ten requests. All sizes are bytes.

| Origin group | Client share | ClientHello | Server share | ServerHello |
|---|---:|---:|---:|---:|
| X25519 | 32 | 235 | 32 | 122 |
| X25519MLKEM768 | 1216 | 1411 | 1120 | 1210 |

The C client reads SSL_get0_group_name after verification. Independently, the server uses CPython’s private SSLContext._msg_callback to parse the actual ClientHello and ServerHello key_share extension (51). This hook may change between Python versions. The decoder records every offered entry and the server selection, rejects unexpected groups or extra Hello pairs, and discards raw data. The selected client share is offeredBytes[selected]. The recording includes the linked client and server library versions, which can differ.

Share lengths count only the key_exchange vector contents. Each Hello length includes its four-byte handshake header and all extensions, excluding TLS record framing and later handshake messages. Client share growth was 1184 bytes while ClientHello growth was 1176 bytes. The remaining fields collectively shrank by eight bytes. The report does not isolate which fields changed. Hello totals can vary across builds. These figures cannot establish total traffic, latency, or the behavior of deployed hosts.

## Why this matters

Cloudflare’s [December 11, 2026 announcement](https://developers.cloudflare.com/changelog/post/2026-12-11-tls-client-key-exchange-group/) scopes cf.tls_client_key_exchange_group to the client connection. [Microsoft’s Front Door documentation](https://learn.microsoft.com/en-us/azure/frontdoor/tls-key-exchange-policy) explains that the origin connection has independent settings. In an inventory, start by listing TLS termination points and identifying where each selected group can be observed. See the [login brief](https://yossibh.github.io/writing/briefs/#cloudflare-post-quantum-login).

Protocol references include [RFC 10024 §4](https://www.rfc-editor.org/rfc/rfc10024.html#section-4) for the hybrid shares (1184 + 32 and 1088 + 32) and [TLS 1.3 key shares](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.2.8).

Developed with AI assistance for implementation, testing and documentation. Original source and styling under [MIT](LICENSE). OpenSSL, CPython, Chromium and Playwright are external tools and are not bundled.
