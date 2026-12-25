# moi-network

Nonblocking IPv4 datagrams, active interfaces and optional discovery for moi 2.3.0 and newer 2.x applications. Windows x64, Linux x64, macOS arm64 and x64, Android arm64 and x86-64. Install with `moi add moi-network@0.1.0`.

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

Manual addresses work on networks that filter broadcast. Android requests INTERNET only. For Wi-Fi multicast reception, add the optional moi-multicast package and attach a lease to the owner during discovery. It releases on pause. See [the executable example](tests/probe/main.moi) and [API metadata](moi-editor.json).
