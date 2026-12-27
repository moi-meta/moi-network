(import (chezscheme) (only (moi) log-line run clear) (moi test)
        (prefix (moi private workers) workers/) (prefix (moi async) async/)
        (prefix (moi-network tcp) tcp/) (prefix (moi-network cost) cost/)
        (prefix (test-peer) peer/))

(define (pump effect cancel?)
  (define end (+ (real-time) 8000))
  (define events '())
  (workers/with-workers
    (lambda ()
      (effect (lambda (event) (set! events (cons event events))))
      (let loop ()
        (workers/poll-workers!)
        (when (and cancel? (pair? events))
          (expect (caddar events) => 'progress)
          ((async/cancel 'session) void)
          (set! cancel? #f))
        (when (workers/workers-pending?)
          (expect (< (real-time) end))
          (sleep (make-time 'time-duration 500000 0))
          (loop)))))
  (reverse events))

(define (session count ipv6? callback seconds cancel? . name)
  (let ([port (peer/start count (if ipv6? 1 0))] [received #f])
    (expect (positive? port))
    (let ([events
            (dynamic-wind void
              (lambda ()
                (pump (tcp/perform 'session (if (pair? name) (car name) (if ipv6? "::1" "127.0.0.1"))
                                  port callback seconds)
                      cancel?))
              (lambda () (set! received (peer/finish))))])
      (when (> count 0) (expect received => count))
      events)))

(define (one events status)
  (expect (length events) => 1)
  (let ([event (car events)])
    (unless (eq? (caddr event) status)
      (when (condition? (cadddr event))
        (log-line (call-with-string-output-port (lambda (p) (display-condition (cadddr event) p))))))
    (expect (caddr event) => status)
    (cadddr event)))

(define (check-session)
  (test "Resolve without dialing, choose a family and validate literals"
    (define (resolve host family)
      (one (pump (tcp/resolve 'name host family 4) #f) 'done))
    (expect (resolve "127.0.0.1" 'auto) => '("127.0.0.1"))
    (expect (resolve "::1" 'ipv6) => '("::1"))
    (let ([v4 (resolve "localhost" 'ipv4)] [both (resolve "localhost" 'auto)])
      (expect v4 => '("127.0.0.1"))
      (expect both => '("::1" "127.0.0.1"))
      (expect (resolve "demo.LOCALHOST." 'ipv6) => '("::1"))
      (log-line (format "NETWORK localhost ~s" both)))
    (for-each
      (lambda (address family)
        (let ([failure (one (pump (tcp/resolve 'name address family) #f) 'failed)])
          (expect (tcp/failure? failure))
          (expect (tcp/failure-kind failure) => 'lookup)
          (expect (tcp/failure-operation failure) => 'resolve)))
      '("::1" "127.0.0.1" ":::" "999.1.1.1")
      '(ipv4 ipv6 auto auto)))

  (test "Hostname race reaches an IPv4-only listener exactly once"
    (define calls 0)
    (define (trial)
      (let ([start (current-time 'time-monotonic)])
        (expect (one (session 1 #f
                       (lambda (client report cancelled?)
                         (set! calls (+ calls 1))
                         (tcp/write-all! client #vu8(0))
                         (tcp/read! client 1))
                       4 #f "localhost") 'done)
                => #vu8(65))
        (let ([dt (time-difference (current-time 'time-monotonic) start)])
          (+ (* 1000000 (time-second dt)) (div (time-nanosecond dt) 1000)))))
    (trial)
    (let ([times (sort < (map (lambda (_) (trial)) (iota 5)))])
      (expect calls => 6)
      (log-line (format "NETWORK hostname-us ~s median ~a" times (caddr times)))))

  (test "Cost uses an independent worker key"
    (let ([value (one (pump (cost/perform 'cost) #f) 'done)])
      (expect (memq value '(unknown metered unmetered)))
      (log-line (format "NETWORK cost ~a" value))))

  (test "Partial reads, peer acknowledgement, EOF and explicit close"
    (for-each
      (lambda (ipv6?)
        (expect
          (one (session 4 ipv6?
                 (lambda (client report cancelled?)
                   (expect-raises error? (tcp/read! client 0))
                   (expect-raises error? (tcp/read! client 1048577))
                   (expect-raises error? (tcp/write-all! client "string"))
                   (expect (tcp/write-all! client #vu8()) => 0)
                   (expect (tcp/write-all! client #vu8(0 1 2 3)) => 4)
                   (expect (tcp/read! client 1) => #vu8(65))
                   (expect (tcp/read! client 1) => #vu8(67))
                   (expect (tcp/read! client 128) => #vu8(75))
                   (expect (eof-object? (tcp/read! client 8)))
                   (expect (tcp/close! client))
                   (expect (not (tcp/close! client)))
                   (expect-raises tcp/failure? (tcp/read! client 1))
                   'complete)
                 5 #f) 'done)
          => 'complete))
      '(#f #t)))

  (test "Read deadline, full session deadline, cancellation and ownership"
    (define (stall client report cancelled?) (tcp/read! client 8))
    (define timeout
      (one (session -1 #f (lambda (c report stopped?) (tcp/read! c 1 .05)) 3 #f) 'failed))
    (expect (tcp/failure? timeout))
    (expect (tcp/failure-operation timeout) => 'read)
    (expect (tcp/failure-kind timeout) => 'timeout)
    (expect (not (tcp/failure-code timeout)))
    (expect (tcp/failure-transferred timeout) => 0)
    (expect (not (one (session -1 #f stall .08 #f) 'timeout)))
    (let* ([start (real-time)]
           [events (session -1 #f (lambda (c report stopped?) (report 'waiting) (stall c report stopped?)) 5 #t)]
           [elapsed (- (real-time) start)])
      (expect events => '((worker session progress waiting)))
      (expect (< elapsed 1500))
      (log-line (format "NETWORK cancel-ms ~a" elapsed)))
    (let ([escaped (one (session -1 #f (lambda (c report stopped?) c) 3 #f) 'done)])
      (expect-raises error? (tcp/read! escaped 1))
      (expect-raises error? (tcp/close! escaped))))

  (test "Backpressure preserves a partial local count without pretending peer receipt"
    (define data (make-bytevector 16777216 1))
    (define failure
      (one (session -1 #f (lambda (c report stopped?) (tcp/write-all! c data .12)) 3 #f) 'failed))
    (expect (tcp/failure? failure))
    (expect (tcp/failure-kind failure) => 'timeout)
    (expect (tcp/failure-operation failure) => 'write)
    (expect (< 0 (tcp/failure-transferred failure) (bytevector-length data)))
    (log-line (format "NETWORK stalled-prefix ~a" (tcp/failure-transferred failure))))

  (test "Refusal is a connect failure and never enters the callback"
    (define port (peer/start 0 0))
    (peer/finish)
    (let ([failure (one (pump (tcp/perform 'session "127.0.0.1" port
                               (lambda args (error 'test "unexpected connection"))) #f) 'failed)])
      (expect (tcp/failure? failure))
      (expect (tcp/failure-operation failure) => 'connect)
      (expect (tcp/failure-kind failure) => 'socket)
      (expect (positive? (tcp/failure-code failure)))))

  (test "Benchmark five acknowledged one MiB transfers after a warmup"
    (define data (make-bytevector 1048576))
    (define (trial)
      (define (transfer client report cancelled?)
        (let ([n (tcp/write-all! client data)])
          (expect n => (bytevector-length data))
          (do ([i 0 (+ i 1)]) ((= i 3))
            (expect (bytevector-u8-ref (tcp/read! client 1) 0) => (bytevector-u8-ref #vu8(65 67 75) i)))
          (expect (eof-object? (tcp/read! client 1)))
          n))
      (let ([start (current-time 'time-monotonic)])
        (expect (one (session (bytevector-length data) #f transfer 6 #f) 'done) => 1048576)
        (let ([dt (time-difference (current-time 'time-monotonic) start)])
          (+ (* 1000000 (time-second dt)) (div (time-nanosecond dt) 1000)))))
    (do ([i 0 (+ i 1)]) ((= i (bytevector-length data)))
      (bytevector-u8-set! data i (bitwise-and i 255)))
    (trial)
    (let ([samples (sort < (map (lambda (_) (trial)) (iota 5)))])
      (log-line (format "NETWORK acknowledged-MiB-us ~s median ~a" samples (caddr samples)))))

  (log-line "PASS TCP probe"))

(run 0
  (lambda (state event)
    (when (equal? event '(start))
      (guard (e [else
                  (log-line (call-with-string-output-port (lambda (p) (display-condition e p))))
                  (raise e)])
        (check-session)))
    state)
  (lambda (state) (clear #x202629)))
