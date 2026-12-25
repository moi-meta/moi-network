# moi-network

Nonblocking IPv4 datagrams, active interfaces and optional discovery for moi 2.4.0 and newer 2.x applications. Windows x64, Linux x64, macOS arm64 and x64, Android arm64 and x86-64. Install with `moi add moi-network@0.2.0`.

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

All operations run on the app thread. Up to 32 live sockets. Send a bytevector with `send!` and an explicit numeric address and port. Receive a fresh vector of source address, source port and bytes. A poll with no datagram returns #f. Operating system errors return `#(socket-error operation code)`. Invalid arguments raise. Use `broadcast!` for directed broadcasts, `join!` and `leave!` for multicast, and `interfaces/addresses` to offer manual connection by address and network mask.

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

Moving from the separate 0.1.0 package? Remove `moi-multicast` with `moi remove moi-multicast`, enable the feature above, and change the import to `moi-network/multicast`. Keep calls to `multicast/listen`. To turn it off, remove the import and calls and run `moi update moi-network@0.2.0 --no-features`.
