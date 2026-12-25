(library (moi-network discovery)
  (export advertise! search! poll! cancel!)
  (import (chezscheme) (prefix (moi-network udp) udp:))
  ;; No application data is decoded. Compare a bounded service discriminator
  ;; byte-for-byte, and advertise only a two-byte port.
  (define-record-type session
    (fields socket destination port query answer expires (mutable retry) (mutable closed)))
  (define (start name destination port offered now timeout)
    (unless (and (string? name) (<= 1 (string-length name) 64)
                 (fixnum? port) (<= 1 port 65535)
                 (or (not offered) (and (fixnum? offered) (<= 1 offered 65535)))
                 (real? now) (finite? now) (real? timeout) (finite? timeout) (> timeout 0))
      (error 'discovery "expected a service, valid ports, seconds and positive timeout"))
    (let* ([q (string->utf8 (string-append "moi/1?" name))]
           ;; Search compares the reply after clearing its port. Chez leaves
           ;; unspecified bytes in an unfilled bytevector.
           [a (make-bytevector (+ 2 (bytevector-length q)) 0)]
           [socket (udp:open! (if offered port 0) (and offered #t))])
      (bytevector-copy! q 0 a 0 (bytevector-length q))
      (bytevector-u8-set! a 5 33)
      (when offered (bytevector-u16-set! a (bytevector-length q) offered (endianness big)))
      (if (udp:socket-error? socket) socket
          (let ([ok (if offered 1 (udp:broadcast! socket #t))])
            (if (udp:socket-error? ok) (begin (udp:close! socket) ok)
                (make-session socket destination port q a (+ now timeout) now #f))))))
  (define (advertise! name port offered now timeout) (start name #f port offered now timeout))
  (define (search! name destination port now timeout)
    (unless (and (string? destination) (<= 1 (string-length destination) 15)
                 (for-all (lambda (c) (or (char<=? #\0 c #\9) (char=? c #\.))) (string->list destination)))
      (error 'search! "expected an IPv4 destination"))
    (start name destination port #f now timeout))
  (define (cancel! s)
    (unless (session-closed s)
      (session-closed-set! s 'cancelled)
      (udp:close! (session-socket s)))
    (session-closed s))
  (define (poll! s now)
    (define socket (session-socket s))
    (define target (session-destination s))
    (define query (session-query s))
    (define reply (session-answer s))
    (define (read-one)
      (let ([packet (udp:receive! socket)])
        (if (or (not packet) (udp:socket-error? packet)) packet
            (let ([host (vector-ref packet 0)] [port (vector-ref packet 1)] [data (vector-ref packet 2)])
              (cond
                [(not target)
                 (and (bytevector=? query data)
                      (let ([sent (udp:send! socket host port reply)]) (and (udp:socket-error? sent) sent)))]
                [(and (= port (session-port s)) (= (bytevector-length reply) (bytevector-length data)))
                 (let ([offered (bytevector-u16-ref data (bytevector-length query) (endianness big))])
                   (bytevector-u16-set! data (bytevector-length query) 0 (endianness big))
                   (and (> offered 0) (bytevector=? data reply) (vector host offered)))]
                [else #f])))))
    (unless (and (real? now) (finite? now)) (error 'poll! "expected monotonic seconds"))
    (cond [(session-closed s)]
          [(>= now (session-expires s)) (cancel! s) (session-closed-set! s 'timeout) 'timeout]
          [(and target (>= now (session-retry s)))
           (session-retry-set! s (+ now .5))
           (let ([sent (udp:send! socket target (session-port s) query)])
             (if (udp:socket-error? sent) sent (read-one)))]
          [else (read-one)])))
