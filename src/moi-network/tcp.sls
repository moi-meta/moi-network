(library (moi-network tcp)
  (export perform read! write-all! close! failure?
          failure-kind failure-operation failure-code failure-transferred)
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

  (define perform
    (case-lambda
      [(key address port work) (perform key address port work 30)]
      [(key address port work seconds) (perform key address port work seconds 10)]
      [(key address port work seconds connect-seconds)
       (unless (and (string? address) (<= 2 (string-length address) 45)
                    (for-all (lambda (c) (or (char<=? #\0 c #\9) (char<=? #\A c #\F)
                                             (char<=? #\a c #\f) (memv c '(#\: #\.))))
                             (string->list address))
                    (fixnum? port) (<= 1 port 65535) (procedure? work))
         (error 'perform "expected a numeric IPv4 or IPv6 address, port 1..65535 and callback"))
       (duration 'perform seconds)
       (let ([host (string-copy address)] [connect-ms (duration 'perform connect-seconds)])
         (async/perform key
           (lambda (report cancelled?)
             (let* ([end (+ (real-time) connect-ms)]
                    [fd ((foreign-procedure "moi_network_tcp_connect" (string int) iptr) host port)])
               (when (< fd 0) (abort! #f 'connect 'socket (- fd) 0))
               (let ([session (make-client fd (get-thread-id) cancelled?)])
                 (dynamic-wind
                   (lambda () (unless (client-fd session) (error 'tcp "connection has ended")))
                   (lambda ()
                     (wait! session 'connect 2 end 0)
                     (work session report cancelled?))
                   (lambda () (close! session))))))
           seconds))])))
