(library (moi-network tcp)
  (export perform resolve read! write-all! close!
          failure? failure-kind failure-operation failure-code failure-transferred)
  (import (chezscheme) (prefix (moi async) async/))

  ;; The runtime owns admission, replacement, cancellation and event delivery.
  ;; There is no second send queue. A stream cannot escape its worker.
  (define-record-type client (fields (mutable fd) owner stopped?))
  (define-condition-type &tcp &error
    make-failure tcp-failure?
    (kind kind-of) (operation operation-of) (code code-of) (transferred count-of))
  (define (failure? value) (tcp-failure? value))
  (define (failure-kind failure) (kind-of failure))
  (define (failure-operation failure) (operation-of failure))
  (define (failure-code failure) (code-of failure))
  (define (failure-transferred failure) (count-of failure))

  (define (duration who seconds)
    (unless (and (real? seconds) (finite? seconds) (< 0 seconds) (<= seconds 86400))
      (error who "expected a positive duration up to 86400 seconds"))
    (max 1 (exact (ceiling (* 1000 seconds)))))
  (define (owned! client)
    (unless (and (client? client) (= (client-owner client) (get-thread-id)))
      (error 'tcp "connection belongs to its callback worker")))
  (define (close! client)
    (owned! client)
    (let ([fd (client-fd client)])
      (and fd
        (begin
          (client-fd-set! client #f)
          ((foreign-procedure "moi_network_tcp_close" (iptr) void) fd)
          #t))))
  (define (abort! client operation kind code count)
    (when client (close! client))
    (raise (condition (make-failure kind operation code count)
                      (make-who-condition operation)
                      (make-message-condition (format "TCP ~a at byte ~a (~a)" kind count code)))))
  (define (remaining client operation end count)
    (owned! client)
    (unless (client-fd client) (abort! client operation 'closed #f count))
    (when ((client-stopped? client)) (abort! client operation 'cancelled #f count))
    (let ([ms (- end (real-time))])
      (when (<= ms 0) (abort! client operation 'timeout #f count))
      ms))
  (define (wait! client operation mode end count)
    (let loop ()
      (let* ([ms (remaining client operation end count)]
             [status ((foreign-procedure __collect_safe "moi_network_tcp_wait" (iptr int int) int)
                      (client-fd client) mode (min ms 20))])
        (cond [(negative? status) (abort! client operation 'socket (- status) count)]
              [(zero? status) (loop)]
              [else (remaining client operation end count)]))))

  (define read!
    (case-lambda
      [(client limit) (read! client limit 10)]
      [(client limit seconds)
       (unless (and (fixnum? limit) (<= 1 limit 1048576))
         (error 'read! "expected 1 to 1048576 bytes"))
       (let ([end (+ (real-time) (duration 'read! seconds))])
         (remaining client 'read end 0)
         (let ([data (make-bytevector limit)])
           (let retry ()
             (let ([n ((foreign-procedure "moi_network_tcp_read" (iptr u8* int) int)
                       (client-fd client) data limit)])
               (cond [(= n -1) (wait! client 'read 0 end 0) (retry)]
                     [(negative? n) (abort! client 'read 'socket (- -1 n) 0)]
                     [(zero? n) (eof-object)]
                     [(= n limit) data]
                     [else (let ([part (make-bytevector n)])
                             (bytevector-copy! data 0 part 0 n)
                             part)])))))]))

  (define write-all!
    (case-lambda
      [(client bytes) (write-all! client bytes 10)]
      [(client bytes seconds)
       (unless (and (bytevector? bytes) (<= (bytevector-length bytes) 16777216))
         (error 'write-all! "expected a bytevector of at most 16 MiB"))
       (let ([total (bytevector-length bytes)] [end (+ (real-time) (duration 'write-all! seconds))])
         (let loop ([sent 0])
           (remaining client 'write end sent)
           (if (= total sent) sent
               (let ([n ((foreign-procedure "moi_network_tcp_write" (iptr u8* int int) int)
                         (client-fd client) bytes sent (min 65536 (- total sent)))])
                 (cond [(positive? n) (loop (+ sent n))]
                       [(= n -1) (wait! client 'write 1 end sent) (loop sent)]
                       [else (abort! client 'write 'socket (and (< n 0) (- -1 n)) sent)])))))]))

  ;; Keep hostnames separate from URL syntax. Applications can pass an
  ;; international name as its ASCII A-label. The OS validates IP literals.
  (define (host-name who host)
    (define (digit? c) (char<=? #\0 c #\9))
    (define (letter? c) (or (char<=? #\A c #\Z) (char<=? #\a c #\z)))
    (define (valid? s)
      (let ([n (string-length s)])
        (if (memv #\: (string->list s))
            (and (<= 2 n 45)
                 (for-all (lambda (c) (or (digit? c) (char<=? #\A c #\F)
                                          (char<=? #\a c #\f) (memv c '(#\: #\.))))
                          (string->list s)))
            (and (or (<= n 253) (char=? (string-ref s (- n 1)) #\.))
                 (let loop ([i 0] [width 0])
                   (if (= i n)
                       (not (char=? (string-ref s (- n 1)) #\-))
                       (let ([c (string-ref s i)])
                         (if (char=? c #\.)
                             (and (> width 0) (not (char=? (string-ref s (- i 1)) #\-))
                                  (loop (+ i 1) 0))
                             (and (< width 63)
                                  (or (letter? c) (digit? c) (and (> width 0) (char=? c #\-)))
                                  (loop (+ i 1) (+ width 1)))))))))))
    (unless (and (string? host) (<= 1 (string-length host) 254) (valid? host))
      (error who "expected an ASCII hostname or numeric IPv4 or IPv6 address"))
    (string-copy host))
  (define (family-code who family)
    (case family
      [(auto) 0] [(ipv4) 4] [(ipv6) 6]
      [else (error who "expected auto, ipv4 or ipv6")]))
  (define (addresses dial)
    (let loop ([index 0] [result '()])
      (let ([address ((foreign-procedure "moi_network_tcp_address" (iptr int) string) dial index)])
        (if address (loop (+ index 1) (cons address result)) (reverse result)))))

  ;; A single budget covers both OS lookups and all socket attempts. Only a
  ;; winning socket leaves this scope. No candidate survives into user code.
  (define (dial host family port ms cancelled?)
    (define operation (if (zero? port) 'resolve 'connect))
    (define end (+ (real-time) ms))
    (define handle ((foreign-procedure "moi_network_tcp_begin" (string int int) iptr) host family port))
    (define (budget)
      (when (cancelled?) (abort! #f operation 'cancelled #f 0))
      (let ([left (- end (real-time))])
        (when (<= left 0) (abort! #f operation 'timeout #f 0))
        (min left 20)))
    (when (zero? handle) (abort! #f 'resolve 'busy #f 0))
    (dynamic-wind void
      (lambda ()
        (let loop ()
          (let ([status ((foreign-procedure __collect_safe "moi_network_tcp_advance" (iptr int) int)
                         handle (budget))])
            (budget)
            (case status
              [(0) (loop)]
              [(1) (if (zero? port) (addresses handle)
                       ((foreign-procedure "moi_network_tcp_take" (iptr) iptr) handle))]
              [(4) (abort! #f 'resolve 'busy #f 0)]
              [else
               (let ([code ((foreign-procedure "moi_network_tcp_dial_error" (iptr) int) handle)])
                 (if (= status 2)
                     (abort! #f 'resolve 'lookup (and (not (zero? code)) code) 0)
                     (abort! #f 'connect 'socket code 0)))]))))
      (lambda () ((foreign-procedure "moi_network_tcp_dispose" (iptr) void) handle))))

  (define resolve
    (case-lambda
      [(key host) (resolve key host 'auto)]
      [(key host family) (resolve key host family 10)]
      [(key host family seconds)
       (let ([name (host-name 'resolve host)] [mode (family-code 'resolve family)]
             [ms (duration 'resolve seconds)])
         (async/perform key
           (lambda (report cancelled?) (dial name mode 0 ms cancelled?))
           seconds))]))

  (define perform
    (case-lambda
      [(key host port work) (perform key host port work 30)]
      [(key host port work seconds) (perform key host port work seconds 10)]
      [(key host port work seconds connect-seconds)
       (perform key host port work seconds connect-seconds 'auto)]
      [(key host port work seconds connect-seconds family)
       (unless (and (fixnum? port) (<= 1 port 65535) (procedure? work))
         (error 'perform "expected a port from 1 to 65535 and a callback"))
       (duration 'perform seconds)
       (let ([name (host-name 'perform host)] [mode (family-code 'perform family)]
             [connect-ms (duration 'perform connect-seconds)])
         (async/perform key
           (lambda (report cancelled?)
             (let* ([fd (dial name mode port connect-ms cancelled?)]
                    [session (make-client fd (get-thread-id) cancelled?)])
               (dynamic-wind
                 (lambda () (unless (client-fd session) (error 'tcp "connection has ended")))
                 (lambda ()
                   (when (cancelled?) (abort! session 'connect 'cancelled #f 0))
                   (work session report cancelled?))
                 (lambda () (close! session)))))
           seconds))])))
