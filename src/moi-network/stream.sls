(library (moi-network stream)
  (export perform resolve read! write-all! close!
          failure? failure-kind failure-operation failure-code failure-transferred
          tls-version alpn)
  (import (chezscheme) (prefix (moi async) async/))

  ;; The runtime owns admission, replacement, cancellation and event delivery.
  ;; There is no second send queue. A stream cannot escape its worker.
  (define-record-type client (fields (mutable fd) owner stopped? (mutable secure)))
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
          (when (client-secure client)
            ((foreign-procedure "moi_network_tls_free" (iptr) void) (client-secure client))
            (client-secure-set! client #f))
          ((foreign-procedure "moi_network_tcp_close" (iptr) void) fd)
          #t))))
  (define (abort! client operation kind code count)
    (when client (close! client))
    (raise (condition (make-failure kind operation code count)
                      (make-who-condition operation)
                      (make-message-condition (format "Stream ~a at byte ~a (~a)" kind count code)))))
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

  (define (tls-failure! client op code count)
    (abort! client op
      (case code
        [(-3) 'certificate] [(-5) 'truncated] [(-6) 'socket]
        [(-7) 'busy] [(-8) 'alpn] [else 'protocol])
      #f count))

  (define (tls-io client mode data offset size)
    ((foreign-procedure "moi_network_tls_transfer" (iptr int u8* int int) int)
     (client-secure client) mode data offset size))
  (define (secure-io client op mode data offset size end sent)
    (let retry ()
      (remaining client op end sent)
      (let ([n (tls-io client mode data offset size)])
        (case n
          [(-1 -2) (wait! client op (if (= n -1) 0 1) end sent) (retry)]
          [else (if (negative? n) (tls-failure! client op n sent) n)]))))
  (define (tls-version client)
    (owned! client)
    (and (client-secure client)
      (case (tls-io client 3 #vu8(0) 0 0)
        [(13) 'tls1.3] [(12) 'tls1.2] [else #f])))
  (define (alpn client)
    (owned! client)
    (and (client-secure client)
      (let* ([data (make-bytevector 255)] [n (tls-io client 4 data 0 255)])
        (and (positive? n)
          (let ([part (make-bytevector n)])
            (bytevector-copy! data 0 part 0 n)
            (utf8->string part))))))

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
             (let ([n (if (client-secure client)
                          (secure-io client 'read 0 data 0 limit end 0)
                          ((foreign-procedure "moi_network_tcp_read" (iptr u8* int) int)
                           (client-fd client) data limit))])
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
           (if (= total sent)
               (begin
                 (when (client-secure client)
                   (secure-io client 'write 2 #vu8(0) 0 0 end sent))
                 sent)
               (let* ([size (min 65536 (- total sent))]
                      [n (if (client-secure client)
                             (secure-io client 'write 1 bytes sent size end sent)
                             ((foreign-procedure "moi_network_tcp_write" (iptr u8* int int) int)
                              (client-fd client) bytes sent size))])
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

  (define (enabled? mode)
    (not (zero? ((foreign-procedure "moi_network_stream_enabled" (int) int) mode))))

  (define (resolve key host family seconds)
    (let ([name (host-name 'resolve host)] [mode (family-code 'resolve family)]
          [ms (duration 'resolve seconds)])
      (async/perform key
        (lambda (report cancelled?)
          (unless (or (enabled? 1) (enabled? 2)) (abort! #f 'resolve 'unavailable #f 0))
          (dial name mode 0 ms cancelled?))
        seconds)))

  (define (offers protocols)
    (unless (and (list? protocols) (<= (length protocols) 16)
                 (for-all (lambda (s)
                            (and (string? s) (<= 1 (string-length s) 255)
                                 (for-all (lambda (c) (char<=? #\! c #\~)) (string->list s))))
                          protocols)
                 (let distinct ([xs protocols])
                   (or (null? xs) (and (not (member (car xs) (cdr xs))) (distinct (cdr xs))))))
      (error 'perform "expected up to 16 distinct ALPN names of 1–255 visible ASCII characters"))
    (let join ([args protocols])
      (cond [(null? args) ""]
            [(null? (cdr args)) (string-copy (car args))]
            [else (string-append (car args) "\n" (join (cdr args)))])))

  (define (handshake client name protocols end)
    (remaining client 'handshake end 0)
    (let ([ptr ((foreign-procedure "moi_network_tls_start" (iptr string string) iptr)
                (client-fd client) name protocols)])
      (when (zero? ptr) (tls-failure! client 'handshake -7 0))
      (client-secure-set! client ptr)
      (let loop ()
        (let* ([ms (min 20 (remaining client 'handshake end 0))]
               [status ((foreign-procedure __collect_safe "moi_network_tls_poll" (iptr int) int)
                        ptr ms)])
          (remaining client 'handshake end 0)
          (cond [(negative? status) (tls-failure! client 'handshake status 0)]
                [(zero? status) (loop)])))))

  (define (perform key transport host port work protocols seconds connect-seconds family)
    (unless (and (memq transport '(tcp tls)) (fixnum? port) (<= 1 port 65535)
                 (procedure? work) (or (eq? transport 'tls) (null? protocols)))
      (error 'perform "expected tcp or tls, port 1–65535 and callback. Only TLS accepts ALPN."))
    (duration 'perform seconds)
    (let ([name (host-name 'perform host)] [mode (family-code 'perform family)]
          [secure? (eq? transport 'tls)] [names (offers protocols)]
          [connect-ms (duration 'perform connect-seconds)])
      (async/perform key
        (lambda (report cancelled?)
          (unless (enabled? (if secure? 2 1))
            (abort! #f 'connect 'unavailable #f 0))
          (let* ([end (+ (real-time) connect-ms)]
                 [fd (dial name mode port connect-ms cancelled?)]
                 [session (make-client fd (get-thread-id) cancelled? #f)])
            (dynamic-wind
              (lambda () (unless (client-fd session) (error 'stream "connection has ended")))
              (lambda ()
                (when secure? (handshake session name names end))
                (remaining session 'connect end 0)
                (work session report cancelled?))
              (lambda () (close! session)))))
        seconds))))
