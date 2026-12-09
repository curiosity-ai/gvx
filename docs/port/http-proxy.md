# HTTP Egress Proxy (C#-only)

The port adds an HTTP filtering proxy for sandbox egress. The Go reference has no such feature. It is off by default; with it off, every code path and every golden stays Go's. `docs/port/divergences.md` records it as a C#-only feature.

The proxy inspects each outbound HTTP request, decides it against an ordered rule list, and can rewrite its headers, including headers that carry host-side secrets the guest never sees. HTTPS is intercepted: the proxy terminates the guest's TLS with a per-sandbox certificate authority and opens a new, fully validated TLS connection upstream.

## 1. Where Interception Happens

The sandbox kernel (the Sentry) is inside the trust boundary that the proxy defends: a guest that escapes into the Sentry must not be able to skip the filter. The proxy therefore runs only in host processes that sit outside the Sentry and already relay every guest TCP flow.

| Front end | Interception point | Why |
| :--- | :--- | :--- |
| `Gvx.Sdk` and `rungvx` (`-net=nat`) | `NatForwarder` in the embedding process (`src/Gvx.Netbackend/NatForwarderEgress.cs`) | The NAT forwarder already owns every outbound TCP flow and dials the host on the guest's behalf. A new hook (`NATConfig.EgressProxy`, `IEgressProxy`) classifies each guest SYN *before* the host dial. |
| `runsc --network=sandbox` | The netgofer process (`runsc/gofer/net`, `--netgofer=proxy`) | Without the netgofer, the Sentry owns AF_PACKET sockets on the host interfaces, so a compromised Sentry could bypass any filter it hosts. The netgofer is a separate host process, with dropped capabilities and its own seccomp filter, that terminates every guest TCP flow in its own netstack and dials the host. `--http-policy-file` therefore turns the netgofer on. |

`StreamInterceptor` (Go's hook) runs after the host dial and cannot combine with NAT policies or bandwidth limits. The egress proxy is a separate hook: it can combine with both, and it is mutually exclusive with `StreamInterceptor`.

### 1.1 Flow Classification

For each guest TCP connection the proxy returns one verdict:

* **Proxy**: destination port in `http_ports` (default 80) or `https_ports` (default 443), or the explicit proxy port on the DNS relay address (`10.0.2.3:<explicit_port>`). The forwarder completes the guest handshake without dialing and hands the connection to the proxy.
* **Relay**: any other port when `other_tcp` is `allow`. The flow takes the normal NAT path.
* **Deny**: any other port when `other_tcp` is `deny` (the default). The guest gets a TCP reset.

UDP flows other than the DNS relay pass only when `other_udp` is `allow` (default `deny`). UDP to an HTTPS port is always dropped, so QUIC clients fall back to TCP, where the proxy sees them.

The guest's own destination still passes the NAT checks (`-isolate-lan`, the NAT policy, the control listener exclusion).

### 1.2 Upstream Selection

The proxy dials the host that the request names, not the address the guest dialed: the `Host` header for HTTP, the TLS server name for HTTPS, the target for the explicit proxy. Names resolve through the same DNS relay that answers the guest. Every resolved address passes the NAT checks again before the dial. A guest therefore cannot pair an allowed name with an address of its choice. The port is the guest's destination port; a `Host` that names another port is answered with `421`.

Because the proxy accepts the guest connection before it dials, an unreachable upstream shows as `502 Bad Gateway` rather than as a refused connection.

## 2. Policy Format

The policy is the `"http"` member of a NAT policy document. Go's parser rejects that member; the port accepts it only when the proxy is enabled. The `"egress"` and `"ingress"` members, when present, go to the unchanged NAT parser, so their errors keep Go's text.

```json
{
  "egress": {"default": "allow"},
  "http": {
    "default": "deny",
    "deny_status": 403,
    "deny_body": "blocked by the sandbox HTTP policy\n",
    "http_ports": [80],
    "https_ports": [443],
    "explicit_port": 3128,
    "other_tcp": "deny",
    "other_udp": "deny",
    "no_sni": "deny",
    "audit": "all",
    "max_request_line": 8192,
    "max_header_bytes": 65536,
    "max_headers": 128,
    "header_timeout_seconds": 30,
    "secrets": {
      "gh": {"env": "GITHUB_TOKEN"},
      "api": {"file": "/run/secrets/api-key"}
    },
    "rules": [
      {"name": "github-api", "action": "allow", "scheme": "https", "host": "api.github.com",
       "methods": ["GET", "POST"], "path": "/repos/",
       "set_headers": [{"name": "Authorization", "secret": "gh", "prefix": "Bearer "}],
       "remove_headers": ["Cookie"]},
      {"name": "pypi", "action": "allow", "host": "*.pythonhosted.org"},
      {"name": "issues", "action": "allow", "scheme": "https", "host": "example.com",
       "path_glob": "/api/*/issues/**",
       "headers": [{"name": "Accept", "prefix": "application/json"}, {"name": "X-Debug", "absent": true}],
       "add_headers": [{"name": "X-Sandbox", "value": "1"}]},
      {"name": "no-admin", "action": "deny", "path": "/admin", "status": 404, "body": "not here\n"}
    ]
  }
}
```

| Field | Meaning |
| :--- | :--- |
| `default` | `allow` or `deny` (default `deny`) for requests that no rule matches. |
| `deny_status`, `deny_body` | The default deny response (400 to 599; body at most 4 KiB). |
| `http_ports`, `https_ports` | Intercepted ports. A port may not be in both. |
| `explicit_port` | Explicit proxy port on `10.0.2.3` for `HTTP_PROXY=http://10.0.2.3:<port>`; 0 (default) turns it off. |
| `other_tcp`, `other_udp` | `allow` or `deny` (default) for flows the proxy does not intercept. |
| `no_sni` | `deny` (default) closes TLS connections without a server name; `allow` uses the destination address as the host. |
| `audit` | `all` (default), `deny` (denials and errors), or `none`. |
| `max_*`, `header_timeout_seconds` | Parser limits: request line (256 B to 64 KiB, default 8 KiB, else `414`), header block (1 KiB to 1 MiB, default 64 KiB, else `431`), fields (8 to 1024, default 128, else `431`), and the time to receive a head. |
| `secrets` | Named host sources: `{"env": NAME}` or `{"file": ABSOLUTE_PATH}`. |
| `rules` | Ordered; the first match decides. At most 1,024 rules; the `"http"` member is at most 64 KiB, the whole document at most 128 KiB. |

A rule matches when every condition it sets holds:

| Condition | Matching |
| :--- | :--- |
| `scheme` | `http` or `https` (intercepted TLS). |
| `host` | Exact (case-insensitive), `*.example.com` (one or more labels below `example.com`, not `example.com` itself), or `*`. IPv6 literals are written without brackets. |
| `port` | The destination port. |
| `methods` | Exact, case-sensitive method tokens. |
| `path`, `path_exact`, `path_glob` | At most one: prefix, exact, or a glob of the path without the query. In a glob, `*` matches within one segment and `**` across segments. Globs have at most 16 stars and 1,024 bytes and match in `O(len(path) * tokens)` time; there are no regular expressions. |
| `headers` | Each entry names a field (case-insensitive) and requires one instance with an exact `value`, a `prefix`, or `"absent": true`. |

Actions are `allow` (with optional `set_headers`, `add_headers`, and `remove_headers`) and `deny` (with optional `status` and `body`). `set_headers` replaces every instance of the field at the position of the first; `add_headers` appends after the request's own fields. Header edits cannot name `Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Upgrade`, `TE`, `Trailer`, or `Expect`.

### 2.1 Secrets

* The sandbox reads every secret once, before the host lockdown. A missing variable, an unreadable file, an empty value, a value over 8 KiB, or a value with CR, LF, or NUL fails the sandbox start.
* Secret bytes live in host memory only. They appear in no guest file, in no audit record, and in no control reply: `net.http_policy_get` returns the policy text, which names only the sources.
* A rule that injects a secret must set `"scheme": "https"` and name a host, so a secret never leaves in clear text and never goes to an arbitrary host.
* Replacement policies may use only secrets read at start, from the same source.
* An upstream that echoes request headers back (for example a debugging endpoint) reveals the injected value to the guest. Inject secrets only toward trusted origins.

## 3. HTTP/1.1 Handling

`src/Gvx.Netbackend/HttpProxy/HttpHead.cs` parses requests security first. The proxy answers with an error and closes the connection on:

* Both `Content-Length` and `Transfer-Encoding`, repeated or list-valued `Content-Length`, a non-decimal length, any coding other than a lone `chunked`, and `Transfer-Encoding` in HTTP/1.0 (`400` or `501`).
* obs-fold, bare CR or LF, NUL anywhere, a space before a colon, invalid field names, and invalid bytes in the request line (`400`).
* Missing or repeated `Host`, or an invalid authority (userinfo, port 0, trailing dot) (`400`).
* An absolute-form target whose authority differs from `Host` (`400`).
* Non-canonical paths: dot segments, empty segments, backslashes, and percent-encoded `.`, `/`, `\`, or NUL (`400`). Path rules therefore match the path the origin serves.
* Unsupported `Expect` values (`417`), unsupported versions (`505`), and `Upgrade` values other than `websocket` and `h2c` (`400`).

Bytes the proxy does not change pass unchanged: field order, case, and spacing survive, and an unedited request head is forwarded as one write. Keep-alive connections get a decision per request. A denied request without a body keeps the connection open; with a body, the deny response closes it. Pipelined requests and synthetic responses keep their order. Chunked bodies relay verbatim while the proxy checks their framing. `100-continue` works because the response pump runs beside the request pump; a denied request is answered at once. A WebSocket upgrade is decided on the upgrade request; after `101` both directions relay raw. An `h2c` upgrade is stripped (`Upgrade`, `HTTP2-Settings`, and their `Connection` tokens), so the origin answers in HTTP/1.1. Responses are parsed only for framing; responses with conflicting framing end the connection with `502`.

### 3.1 Explicit Proxy

With `explicit_port` set, the guest may use `HTTP_PROXY=http://10.0.2.3:<port>` (transparent interception still applies to every other connection). The proxy accepts absolute-form requests, with a decision per request and a new upstream per authority, and one `CONNECT host:port` per connection. After `CONNECT`, a TLS ClientHello starts interception (its server name must equal the CONNECT host), and anything else is parsed as HTTP for that host. A `CONNECT` to an endpoint that no rule could allow is denied at once. `Proxy-Connection` and `Proxy-Authorization` are dropped.

## 4. TLS Interception

* **CA**: one ECDSA P-256 certificate authority per sandbox, created at start with `System.Security.Cryptography` (`ProxyCertificateAuthority`), valid for one year, path length 0. The key stays in host memory; the guest receives only the certificate.
* **Leaves**: minted per server name, signed by the CA, with one shared P-256 leaf key, SAN, server-auth EKU, and AKI; cached in an LRU of 1,024 names.
* **Guest side**: TLS 1.2 and 1.3; ALPN offers only `http/1.1`. Clients that insist on HTTP/2 only fail the handshake (HTTP/2 is future work).
* **Server name**: read from the ClientHello before the handshake (`TlsClientHello`, bounded to 64 KiB). Each request's `Host` must equal it (`421` otherwise), which stops domain fronting past host rules.
* **Upstream**: a new TLS connection to the named host with SNI, `http/1.1`, and full chain and name validation against the host's roots, which the sandbox reads before the lockdown. Revocation is not checked and missing intermediates are not fetched (`DisableCertificateDownloads`); a failure answers `502` with the reason.
* **Pinning**: clients that pin certificates or public keys reject the minted leaves.

### 4.1 Guest Trust

The CA is trusted automatically in whatever image runs. At container start, after the root is mounted and before the init process runs, `ProxyTrust.Install` (`src/Gvx.Runsc/Hostcerts/ProxyTrust.cs`) adds it to the trust stores it finds, without touching the host image:

* With the default overlay root (memory-backed upper layer), changed copies go into the upper layer, so nothing persists.
* With a persistent root (an ext4lite root volume), generated files are bind-mounted over the originals from a private tmpfs, and no new files are created.

| Store | Paths |
| :--- | :--- |
| PEM bundles | `/etc/ssl/certs/ca-certificates.crt` (Debian, Ubuntu, Alpine), `/etc/ssl/cert.pem` (Alpine), `/etc/pki/tls/certs/ca-bundle.crt`, `/etc/pki/tls/cert.pem`, `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem`, `/etc/pki/ca-trust/extracted/openssl/ca-bundle.trust.crt` (RHEL, Fedora, CentOS), `/etc/ssl/ca-bundle.pem`, `/var/lib/ca-certificates/ca-bundle.pem` (SUSE), `/etc/pki/tls/cacert.pem` |
| OpenSSL CApath | `/etc/ssl/certs/<subject hash>.N` (OpenSSL's `X509_NAME_hash`, checked against `openssl x509 -hash`) |
| Python | `certifi/cacert.pem` and `pip/_vendor/certifi/cacert.pem` under `site-packages` and `dist-packages` of `/usr/lib`, `/usr/local/lib`, `/usr/lib64`, `/opt/conda/lib`, and `/root/.local/lib` (at most 32 directories) |
| Java | `cacerts` under `$JAVA_HOME` (image environment), `/opt/java/openjdk`, `/usr/lib/jvm/*` (`lib/security` and `jre/lib/security`), and `/etc/ssl/certs/java/cacerts`. JKS, JCEKS, and PKCS#12 with the default password `changeit` or none. The editor (`JavaKeystore`) appends one trusted entry and recomputes the JKS digest or the PKCS#12 MAC (PKCS#12 entries carry Oracle's trusted key usage attribute, without which Java ignores them). |
| Standalone | `/etc/gvx/http-proxy-ca.pem` (the CA alone). When the image has no PEM bundle but has `/etc/ssl/certs` (debian-slim without `ca-certificates`), the installer also creates `/etc/ssl/certs/ca-certificates.crt` with the CA, so apt, curl, and OpenSSL find it at their default path. |

The sandbox then adds environment variables that neither the image nor the user set:

| Variable | Value | Honored by |
| :--- | :--- | :--- |
| `SSL_CERT_FILE` | The CA file, only when the image has no system bundle. | OpenSSL-based clients (curl with OpenSSL, wget, Python `ssl`, Ruby, git). |
| `REQUESTS_CA_BUNDLE` | The system bundle (or the CA file). | Python requests. |
| `CURL_CA_BUNDLE` | The system bundle (or the CA file). | curl, and pip through requests. |
| `NODE_EXTRA_CA_CERTS` | The CA file (or the system bundle). | Node.js (adds to its built-in roots). |

`rungvx --http-install-ca=false` turns both layers off; `--http-ca-out FILE` writes the CA so other tools can trust it.

### 4.2 What Cannot Be Trusted Automatically

| Client | Why | Remedy |
| :--- | :--- | :--- |
| Compiled-in root sets (Rust `webpki-roots` with rustls, Go programs built with an embedded `x509roots/fallback`, Deno with its bundled roots, Bun) | The roots are in the binary. | Use the platform verifier (`rustls-platform-verifier`, `rustls-native-certs`), or `--http-ca-out` and the client's own CA option. |
| Certificate or public-key pinning (mobile SDKs, some CLIs and package managers) | The pin rejects any leaf the proxy mints. | Allow the host with an `other_tcp` relay on a dedicated port, or disable pinning. |
| NSS databases (`~/.pki/nssdb`, Firefox and Chromium profiles, RHEL's p11-kit trust modules) | The installer does not edit NSS databases or p11-kit sources. | Run `certutil -A -t C,, -i /etc/gvx/http-proxy-ca.pem` in the guest, or `update-ca-trust` on RHEL. |
| Java stores with another password, other formats (BKS), or PKCS#12 MAC algorithms other than HMAC-SHA1/256/384/512 (PBMAC1) | The editor cannot authenticate the store. | `keytool -importcert` in the guest. The skipped store is reported as a warning. |
| Trust bundles outside the searched paths (virtualenvs elsewhere, vendored bundles in applications) | The search is bounded. | Point the client at `/etc/gvx/http-proxy-ca.pem` or at the system bundle. |
| HTTP/2-only clients, and HTTP/3 (QUIC) | The proxy speaks HTTP/1.1; UDP to HTTPS ports is dropped. | Most clients fall back; HTTP/2 support is future work. |

## 5. Control and Lifecycle

* `net.http_policy_get` and `net.http_policy_set` (next to `net.policy_get` and `net.policy_set`) take and return `{"policy": <"http" member>}`. They exist only while the proxy runs, under the capabilities `net.http_policy.read` and `net.http_policy.write`, which the sandbox derives from `net.policy.read` and `net.policy.write` (so `--control-disable net.policy` disables both). A replacement applies from the next request of each open connection.
* Each decision is a sandbox event of type `http` with action `allow`, `deny`, or `error` and the attributes `scheme`, `method`, `host`, `port`, `path` (at most 256 bytes, without the query), `rule`, `status`, and `reason`. `policy_set` emits action `policy_set`. Header values never appear.
* Checkpoints are refused while the proxy runs, and `Restore` rejects a configuration with the proxy, so the CA key is never saved into a bundle or the guest image.
* `Config.HttpProxy` (`HttpProxyConfig`) enables the proxy in the SDK. `rungvx run` takes `--http-policy-file FILE`, `--http-ca-out FILE`, `--http-upstream-ca FILE` (extra PEM roots for upstream servers, for private CAs), and `--http-install-ca`; the flags are hidden from usage text so that Go's help output stays unchanged.

### 5.1 runsc

runsc takes the same four flags as hidden global flags (`src/Gvx.Runsc/Gofer/Net/NetgoferHttpProxy.cs`). They require `--network=sandbox` and turn on `--netgofer=proxy`. The policy document may hold only the `"http"` member.

1. `runsc create` (root container) reads the policy, the secrets, and the host roots, creates the CA, writes `--http-ca-out`, and adds the CA certificate (not its key) to the spec as the annotation `dev.gvx.http-proxy.ca` (`dev.gvx.http-proxy.no-install` with `--http-install-ca=false`).
2. When it starts the netgofer, runsc writes the policy, the secret values, the CA certificate and key, and the roots into a memfd and donates it as `--http-proxy-fd`. The key never touches a file system.
3. The netgofer builds the proxy and loads TLS before it installs its seccomp filter. It reads `/etc/resolv.conf` and `/etc/hosts` of its own view at that point and later resolves names with its own UDP DNS client. Every upstream address passes the netgofer's egress filter (no link-local or, without `--netgofer=proxy-loopback`, loopback destinations).
4. The Sentry installs the CA from the annotation into each container's root before its init process starts (`src/Gvx.Runsc/Boot/HttpProxyTrust.cs`), and adds the trust variables to the init process environment. With the root overlay (`--overlay2=root:*`, the default) the changed copies go into the overlay's upper layer; otherwise, and for read-only roots, generated files are mounted over the originals. Sub-containers use the CA of the first container that carried the annotation.

Audit records go to the netgofer log; runsc has no event stream. There is no explicit proxy port and no hot replacement under runsc (the netgofer has no control socket). Processes started by `runsc exec` do not get the trust variables (their environment comes from the exec request).

## 6. Host Lockdown

The embedding process applies its host lockdown (seccomp, Landlock) after `New`. Everything the proxy needs from the file system happens before: secrets are read, host roots are collected into memory, the CA is created, and one loopback TLS handshake loads the TLS library, its configuration, and the chain builder. Upstream validation uses the in-memory roots (`X509ChainTrustMode.CustomRootTrust`), so no trust store opens after the lockdown.

## 7. Tests

These tests are C#-only; the Go oracle has nothing to compare against.

| Test | Covers |
| :--- | :--- |
| `HttpPolicyTests` | Document splitting, Go's NAT error text, defaults, validation and limits, matching, globs (including a pattern that is exponential for backtracking matchers), secrets, zero-allocation matching. |
| `HttpProxyTests` | A corpus of smuggling and malformed requests, accepted forms, limits, chunk sizes, zero-allocation parsing, and end-to-end sessions over loopback against an echo upstream: keep-alive, unchanged heads, deny, pipelining, host switching, chunked bodies, `100-continue`, WebSocket, `h2c`, header edits, `502`, `421`, HTTPS interception with secret injection, SNI checks, upstream validation failure, missing SNI, the leaf cache, the explicit proxy with absolute form and CONNECT, classification, and hot replacement. |
| `ProxyTrustTests` | The Java store editor against stores that keytool wrote (JKS digest, PKCS#12 MAC), JDK 18+ stores without a MAC, the OpenSSL subject hash against `openssl x509 -hash`, and installation into every listed store. |
| `scripts/proxy-e2e.sh` (`ProxyE2ETests`) | Real guests under the C# rungvx: curl, Python requests and urllib, and Go net/http through allow, deny, path, header-match, and header-injection rules against a host server that echoes the request heads it receives, over HTTP and HTTPS, a WebSocket case, a denied port, and the guest environment (the secret is absent). Then one HTTPS request with header injection per pinned image of the container suite: alpine (busybox wget), debian-slim (apt-helper), python (pip's vendored requests and urllib), node (https and fetch), golang (curl and Go), eclipse-temurin (Java HttpClient, and keytool listing the edited store), and nginx (curl). Finally the C# runsc with `--network=sandbox`: the same rules through the netgofer, with the echo server inside the sandbox's network namespace. |

## 8. Future Work

HTTP/2 on both sides, response inspection, checkpoint support (carrying the policy and re-creating the CA), NSS database editing, and per-rule upstream CA bundles.
