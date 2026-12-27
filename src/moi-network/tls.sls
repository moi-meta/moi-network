(library (moi-network tls)
  (export perform resolve read! write-all! close!
          failure? failure-kind failure-operation failure-code failure-transferred
          version alpn profile perform-with forget-sessions!
          dispose! resumed? peer-chain)
  (import (except (chezscheme) profile) (prefix (moi-network stream) stream/))

  (define profile
    (case-lambda
      [(host port) (profile host port '())]
      [(host port protocols) (profile host port protocols 0)]
      [(host port protocols lifetime) (profile host port protocols lifetime #f)]
      [(host port protocols lifetime roots) (profile host port protocols lifetime roots #f #f)]
      [(host port protocols lifetime roots chain key)
       (stream/tls-profile host port protocols lifetime roots chain key)]))

  (define perform-with
    (case-lambda
      [(key profile work) (perform-with key profile work 30)]
      [(key profile work seconds) (perform-with key profile work seconds 10)]
      [(key profile work seconds connect-seconds)
       (perform-with key profile work seconds connect-seconds 'auto)]
      [(key profile work seconds connect-seconds family)
       (stream/perform-with key profile work seconds connect-seconds family)]))

  (define (forget-sessions! profile) (stream/forget-sessions! profile))
  (define (dispose! profile) (stream/dispose! profile))
  (define (resumed? client) (stream/resumed? client))
  (define (peer-chain client) (stream/peer-chain client))

  (define perform
    (case-lambda
      [(key host port work) (perform key host port work '())]
      [(key host port work protocols) (perform key host port work protocols 30)]
      [(key host port work protocols seconds) (perform key host port work protocols seconds 10)]
      [(key host port work protocols seconds connect-seconds)
       (perform key host port work protocols seconds connect-seconds 'auto)]
      [(key host port work protocols seconds connect-seconds family)
       (stream/perform key 'tls host port work protocols seconds connect-seconds family)]))

  (define resolve
    (case-lambda
      [(key host) (resolve key host 'auto)]
      [(key host family) (resolve key host family 10)]
      [(key host family seconds) (stream/resolve key host family seconds)]))

  (define read!
    (case-lambda
      [(client limit) (stream/read! client limit)]
      [(client limit seconds) (stream/read! client limit seconds)]))
  (define write-all!
    (case-lambda
      [(client bytes) (stream/write-all! client bytes)]
      [(client bytes seconds) (stream/write-all! client bytes seconds)]))
  (define (close! client) (stream/close! client))
  (define (version client) (stream/tls-version client))
  (define (alpn client) (stream/alpn client))
  (define (failure? value) (stream/failure? value))
  (define (failure-kind failure) (stream/failure-kind failure))
  (define (failure-operation failure) (stream/failure-operation failure))
  (define (failure-code failure) (stream/failure-code failure))
  (define (failure-transferred failure) (stream/failure-transferred failure)))
