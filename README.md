# moi-network

UDP, LAN discovery and optional TCP and authenticated TLS clients with hostname resolution, network cost and Android multicast for moi 2.4.0 through 2.x. Supports Windows x64, Linux x64, macOS arm64 and x64, Android arm64 and x86-64.

| What you need | Install |
| --- | --- |
| UDP, interfaces and discovery | `moi add moi-network@0.6.0` |
| DNS and TCP clients | `moi add moi-network@0.6.0 --features tcp` |
| Network cost and stream client | `moi add moi-network@0.6.0 --features cost,tcp` |
| Authenticated TLS clients | `moi add moi-network@0.6.0 --features tls` |
| All features | `moi add moi-network@0.6.0 --features cost,multicast,tcp,tls` |

For an existing project use `moi update` with the full selection. Features are independent. Omit unused imports. Both editors and `moi api` use the project's selection. Browse the [versioned API reference](https://moi-meta.github.io/moi-registry/?package=moi-network%400.6.0).

## Authenticated TLS clients

Install with `--features tls`. Use the **original hostname** for DNS, SNI and certificate verification. A numeric address requires a matching IP identity. The callback runs on a worker only after the handshake succeeds.

```scheme
(import
  moi
  moi-network/tls)

(defn connection-info [client report cancelled?]
  (list (tls/version client) (tls/alpn client)))

(defevent update [state event]
  (on :connect []
    => (moi/with-effects "Connecting"
         (tls/perform :service "example.org" 443 connection-info '("http/1.1") 15 10 :auto)))
  (on :worker [:service :done info] => (format "Verified ~a" info))
  (on :worker [:service :failed reason]
    => (if (tls/failure? reason) (symbol->string (tls/failure-kind reason)) "Callback failed"))
  (on :worker [:service :timeout _] => "Timed out")
  (else => state))
```

- Omit the final four arguments for no ALPN, a 30 s session, a 10 s connection budget and `:auto`. DNS, connection attempts and the handshake share the connection budget. A nonempty ALPN list requires negotiation of one offered name. Supply up to 16 distinct visible ASCII strings of 1–255 characters. The version is `tls1.3` or `tls1.2`. ALPN returns a string or `#f`.
- Use `tls/write-all!`, `tls/read!`, `tls/close!` and cancellation as in the TCP example below. A successful write means local acceptance. Reads return EOF on a clean TLS close. Treat truncation or socket failure as an incomplete exchange. The application owns framing. Use the SDK HTTP client for ordinary web requests.
- A certificate, protocol or ALPN failure ends the attempt. There is no plaintext retry or verification bypass. Replacing or cancelling the key suppresses late replies. Up to four handshakes run concurrently. A slow OS trust check may finish after cancellation and its result is discarded.
- For code shared between transports, import `moi-network/stream` and use `stream/read!` and `stream/write-all!`. `stream/perform` takes the explicit transport `:tls` or `:tcp` after the key. It reports `unavailable` for a disabled transport before opening a socket. Enable both features only when both are needed.

### Runtime and trust

The optional [Rust engine](engine/) uses rustls and ring, with TLS 1.3 preferred and TLS 1.2 available. Separate system TLS implementations would save bundled space and receive OS protocol updates, but require maintaining four different handshake, I/O and error paths. A single pinned engine gives consistent ALPN, cancellation and truncation behavior. Package maintainers must rebuild it for upstream security fixes. The manifest pins a SHA-256 verified runtime per target. Application builds need neither Rust nor moi-crypto. Leaving out `tls` omits this runtime and Android bridge.

Desktop verification uses [rustls-platform-verifier](https://github.com/rustls/rustls-platform-verifier) with system trust. Android checks the chain and hostname with the platform trust manager's accepted issuers and applies Android's host-aware trust check. Profiles that specify their own anchors use rustls WebPKI with that list exclusively. This deliberately replaces platform trust and Android host policy for that endpoint. Use system trust unless the service has an independently provisioned private authority.

## TLS profiles and mutual authentication

`tls/perform` keeps its existing behavior. Each call uses system trust with no client identity or session cache. Create a profile to configure a specific service or reuse its sessions. The [example](example/main.moi) creates one at startup, reads a reply to receive tickets, shows the negotiated protocol and chain length, and disposes it on stop.

```scheme
(import
  moi-network/tls)

(defn make-service [ca leaf key]
  (dynamic-wind void
    (fn []
      (tls/profile "devices.example.org" 443 '("http/1.1") 120
        (list ca) (list leaf) key))
    (fn [] (bytevector-fill! key 0))))

(defn inspect [client report cancelled?]
  (list (tls/version client) (tls/resumed? client)
        (length (tls/peer-chain client))))

(defn connect [service]
  (tls/perform-with :devices service inspect 15 10 :auto))
```

- **Server trust.** Pass `#f` (the default) for system trust. To trust only your own service authorities, supply 1–16 DER CA bytevectors. An empty list is an error. Hostname checks always apply. Never trust an unverified certificate from the network. The optional protocol list must match what your application speaks.
- **Client identity.** Supply the client leaf first, followed by any intermediate certificates. Pair it with an unencrypted PKCS#8 DER private key of at most 64 KiB. Each list may contain up to 16 certificates and 256 KiB including four length bytes per item. Omit both identity arguments for server authentication only. System roots and a client identity can be used together. The server decides whether to request and accept the identity. TLS 1.3 may report rejection at the first I/O. Wait for the application response.
- **Ownership.** Construct a profile once outside rendering with the native runtime active. Parsing is synchronous and copies the public data into native storage. The native signer parses the borrowed key before returning. Obtain it from protected storage and clear the caller's mutable buffer even on failure. Never persist credentials in application state, logs or assets. Clearing a buffer cannot erase earlier copies made by a runtime or provider. Malformed roots, mismatched keys and slot exhaustion raise `certificate`, `identity` or `busy` conditions without credential bytes.
- **Inspection.** Inside the worker, `tls/peer-chain` returns fresh leaf-first DER copies of the verified peer chain. A root may be absent. Resumption can return the original chain. Use this for inspection after authentication. It cannot change acceptance of a certificate. `tls/resumed?` reports actual reuse.
- **Reuse.** `(tls/profile "example.org" 443 '("http/1.1") 120)` enables resumption for 120 seconds. Default zero disables it. A nonzero integer up to 3600 bounds a cache generation from its first use. Expiry is checked on access. Up to 32 live profiles hold separate rustls caches for a single host, port, ordered ALPN offer, trust policy and client identity. Each holds at most eight TLS 1.3 tickets and one TLS 1.2 session. Nothing is written to disk. Early data is disabled. Read a response to process TLS 1.3 tickets. A server may always request a full handshake.
- **Retirement.** `(tls/forget-sessions! service)` detaches the cache for future connections. Call it when platform trust changes. To rotate credentials or sign out, cancel active worker keys and call `(tls/dispose! service)`. Already admitted connections can finish. They cannot repopulate the new cache. A second disposal returns false. Never reuse a retired profile. Shutdown releases remaining registrations.

## TCP clients

Try the [local echo example](example/main.moi) by copying it over a new project's `main.moi` and adding `--features cost,tcp,tls`. Run a TCP echo service on the same device at 127.0.0.1 port 9000. The cost and resolve buttons work without a server. Only **Check TLS** contacts example.org.

```scheme
(import
  moi
  moi/async
  moi-network/tcp)

(defn read-greeting [client report cancelled?]
  (tcp/write-all! client (string->utf8 "hello\n") 2)
  (tcp/read! client 256 2))

(defevent update [state event]
  (on :connect []
    => (moi/with-effects "Waiting" (tcp/perform :hello "localhost" 9000 read-greeting 5 2 :auto)))
  (on :stop-request []
    => (moi/with-effects "Cancelled" (async/cancel :hello)))
  (on :worker [:hello :done chunk]
    => (if (eof-object? chunk) "Peer closed" (format "Read ~a bytes" (bytevector-length chunk))))
  (on :worker [:hello :timeout _] => "Session timed out")
  (on :worker [:hello :failed reason]
    => (if (tcp/failure? reason) (symbol->string (tcp/failure-kind reason)) "Callback failed"))
  (else => state))
```

- **Endpoints.** Use an ASCII hostname, IPv4 address or bare IPv6 address and port 1–65535. For international names supply the ASCII A-label. Leave out URL schemes, brackets and interface suffixes. Numeric addresses bypass DNS. TCP here is a plain byte stream without TLS, peer authentication or message framing. Use HTTPS for sensitive web traffic.
- **Choosing a family.** Existing numeric calls still work. The last argument defaults to `:auto`. Use `:ipv4` or `:ipv6` to restrict the lookup and connections. One connection budget covers resolution and every attempt. Only the winner reaches your callback.
- **Lifetime.** `tcp/perform` returns an effect. Only its worker callback owns the client. Return a result to close automatically, including on exceptions. `tcp/close!` closes early and returns true only once. From update, cancel or replace the same key to suppress pending events. Check `cancelled?` in your own loops. Calls to `report` coalesce.
- **Deadlines.** The optional session and connect limits default to 30 and 10 seconds. Queue time counts toward the session. Each read or whole write gets 10 seconds by default. Supply positive seconds up to 86400. Socket waits check cancellation at intervals of at most 20 ms. User callbacks must cooperate.
- **Backpressure.** The SDK shares four running workers and 64 outstanding jobs. A full queue rejects additional jobs. Each write accepts at most 16 MiB and waits on its own worker, with no second send queue. A successful count means the local socket accepted those bytes. Only an application reply can confirm what the peer processed.
- **Reading.** Request 1 byte to 1 MiB. A read returns a nonempty bytevector up to that size or an EOF object. Accumulate and validate a full message before decoding it. Bound the total size in your protocol.
- **Failure.** A socket error or operation timeout closes the client. Check `tcp/failure?`, then inspect `failure-operation`, `failure-kind`, `failure-code` and `failure-transferred` in the same module. The count covers only the failing write. Avoid blindly retrying a partially sent request. Session expiry delivers a worker timeout event instead.

### Resolve without connecting

Return `(tcp/resolve :addresses "localhost" :auto 3)` as an effect and handle
`(worker addresses done ("::1" "127.0.0.1"))`. Family and seconds default to
`:auto` and 10. The result alternates families starting with IPv6, preserving
OS order within each family, with up to eight distinct addresses per family.
A standalone lookup waits for all selected families and can use one successful
family if the other fails. To connect, pass the name directly to `tcp/perform`.

With `:auto`, the worker asks for both families concurrently. A connection can
start before the second answer arrives. IPv4 waits up to 50 ms for pending
IPv6. Connection attempts alternate available families at 250 ms intervals.
A failed attempt allows an earlier retry, at least 10 ms after the previous
start. Losing sockets close before the callback. This is a bounded
[Happy Eyeballs](https://www.rfc-editor.org/rfc/rfc8305.html) strategy.
[Localhost names](https://www.rfc-editor.org/rfc/rfc6761.html#section-6.3)
stay on the device even if its hosts file lists just one family.

Use `async/cancel` with the same key to stop waiting. An OS lookup may
outlive the request. Late results are discarded. At most eight native lookups
can be outstanding across workers. A full resolver reports operation
`resolve` and kind `busy`. No usable address reports `lookup`. A standalone
deadline delivers a worker timeout. UDP continues to take numeric addresses.

## Network cost

Import `moi-network/cost` and return `(cost/perform :network-cost)` as an effect. Handle `(worker network-cost done value)` where the value is `metered`, `unmetered` or `unknown`. Query again before a large transfer. This snapshot cannot establish reachability or predict a bill.

| Platform | Signal |
| --- | --- |
| Android | [Active network metering](https://developer.android.com/reference/android/net/ConnectivityManager). Only this feature adds ACCESS_NETWORK_STATE. |
| Windows | [Network List Manager cost flags](https://learn.microsoft.com/en-us/windows/win32/api/netlistmgr/ne-netlistmgr-nlm_connection_cost). |
| Linux | [NetworkManager Metered](https://www.networkmanager.dev/docs/api/latest/nm-dbus-types.html) on the system bus. Guesses or missing services yield `unknown`. |
| macOS | Returns `unknown`. We do not infer billing from [path expense](https://developer.apple.com/documentation/network/nwpath/isexpensive). |

## UDP and discovery

```scheme
(import
  moi-network/udp
  moi-network/interfaces
  moi-network/discovery)

(def socket (udp/open! 0))
(unless (udp/socket-error? socket)
  (udp/send-text! socket "127.0.0.1" (udp/port socket) "hello")
  (let [packet (udp/receive! socket)]
    (when (and packet (not (udp/socket-error? packet)))
      (display (udp/text packet))))
  (udp/close! socket))
```

UDP and discovery operations run on the app thread. Up to 32 live sockets. Send a bytevector with `send!` and an explicit numeric address and port. Receive a fresh vector of source address, source port and bytes. A poll with no datagram returns #f. Operating system errors return `#(socket-error operation code)`. Invalid arguments raise. Use `broadcast!` for directed broadcasts, `join!` and `leave!` for multicast, and `interfaces/addresses` to offer manual connection by address and network mask.

`(discovery/advertise! "chat" 41000 41001 now 15)` listens on 41000 and offers 41001. `(discovery/search! "chat" "255.255.255.255" 41000 now 4)` creates an independent query. Call `(discovery/poll! session now)` with monotonic seconds to answer or receive. A search returns an address and port vector for each matching reply. Stop after selection with `discovery/cancel!`. Cancel on pause, unmount or timeout and recreate on resume. Replies may repeat. Validate the peer separately. Discovery is unauthenticated and carries no application secrets.

Manual addresses work on networks that filter broadcast. The default Android build requests only INTERNET. See [the executable example](tests/probe/main.moi) and [API metadata](moi-editor.json).

## Optional Wi-Fi multicast reception

Run `moi add moi-network --features multicast` or `moi update moi-network --features multicast` for an existing pin. The feature adds the `moi-network/multicast` module, Android service, ACCESS_WIFI_STATE and CHANGE_WIFI_MULTICAST_STATE. The socket operations `udp/join!` and `udp/leave!` remain available without this feature. The lock controls Android Wi-Fi filtering. You still need to join the group and manage your sockets.

```scheme
(import
  moi-network/multicast
  moi/ui)

(defview lobby [searching?]
  (multicast/listen :lan searching? (ui/text "Local devices")))
```

Use a unique key per receiver. Stop on timeout or cancellation. The lock releases on pause or disposal and reacquires on resume while active. Expect `held`, `released` or `unavailable` native-service events. On desktop the owner passes through unchanged. A network may still filter packets, so keep a manual address option. See the [Android lifecycle probe](tests/multicast/main.moi).

Moving from the separate 0.1.0 package? Remove `moi-multicast` with `moi remove moi-multicast`, enable the feature above, and change the import to `moi-network/multicast`. Keep calls to `multicast/listen`. To turn it off, remove the import and calls and run `moi update moi-network@0.6.0 --no-features`.

## Release checks

From the moi SDK checkout run `moi test --suite network-client --source ../moi-network` for the desktop host, or add `--target x86_64 --serial SERIAL` for a test emulator. The private peer binds only to loopback. It verifies the byte sequence before acknowledging, stalls to force a partial write and tests EOF, cancellation, timeouts, ownership and refusal. The benchmark includes scheduling, connect, transfer, acknowledgement, EOF and cleanup. It logs five 1 MiB samples after one warmup. The `network-features` suite checks Android packaging with all features, each one alone and none. Neither fixture ships in the library.

Run `moi test --suite network-tls --source ../moi-network` for stalled, cancelled and plaintext peers. Set `MOI_NETWORK_LIVE=1` to also negotiate HTTP/1.1 with example.org and exchange encrypted bytes. The manual release workflow includes this live check. Run `cargo test --locked --release --manifest-path engine/Cargo.toml -- --nocapture` in the package checkout for loopback certificate, identity, ALPN, closure and version tests. The benchmark reports five full handshake times per protocol after warmup. Its private test authority exists only in the test process.

### Mutual TLS measurements for 0.6.0

The [release tests](https://github.com/moi-meta/moi-network/blob/v0.6.0/engine/src/sessions.rs) issue temporary server and client identities and require mutual authentication. They assert the actual handshake kind, inspect the server chain on full and resumed streams, verify the client identity on the server and exchange bytes. They reject missing credentials, a wrong authority and mismatched keys. They also exercise lifetime expiry, cache reset, disposal, isolation by endpoint and profile, and fallback after a server restart.

Median client times after one warmup, nine samples per mode. The same loopback server requires a client certificate in both modes. DNS, TCP setup, profile preparation, payload processing and rendering are excluded. The [desktop measurements](https://github.com/moi-meta/moi-network/actions/runs/52176021768) use GitHub-hosted runners.

| Host | 1.3 full | 1.3 resumed | 1.2 full | 1.2 resumed |
| --- | ---: | ---: | ---: | ---: |
| Windows Server 2022 x64 | 13.02 ms | 15.07 ms | 30.75 ms | 15.15 ms |
| Ubuntu 22.04 x64 | 6.76 ms | 2.99 ms | 9.61 ms | 2.56 ms |
| macOS 15 ARM64 | 10.64 ms | 10.79 ms | 20.69 ms | 10.46 ms |
| macOS 15 Intel | 8.07 ms | 4.66 ms | 10.93 ms | 3.76 ms |
| Android 15 x86_64 emulator, 16 KiB pages | 25.30 ms | 6.61 ms | 45.18 ms | 6.13 ms |

A test-only counter measured gross client-thread allocation requests over the same interval. Across these runs, TLS 1.3 used about 29.7 kB full and 22.0 kB resumed. TLS 1.2 used 29.7 and 17.6 kB respectively. Resident memory and retained cache size are separate quantities. TLS 1.3 timing varied with host scheduling and was slower on Windows here. The test does not predict physical phone performance.
