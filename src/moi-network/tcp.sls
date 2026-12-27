(library (moi-network tcp)
  (export perform resolve read! write-all! close!
          failure? failure-kind failure-operation failure-code failure-transferred)
  (import (chezscheme) (prefix (moi-network stream) stream/))

  (define perform
    (case-lambda
      [(key host port work) (perform key host port work 30)]
      [(key host port work seconds) (perform key host port work seconds 10)]
      [(key host port work seconds connect-seconds)
       (perform key host port work seconds connect-seconds 'auto)]
      [(key host port work seconds connect-seconds family)
       (stream/perform key 'tcp host port work '() seconds connect-seconds family)]))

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
  (define (failure? value) (stream/failure? value))
  (define (failure-kind failure) (stream/failure-kind failure))
  (define (failure-operation failure) (stream/failure-operation failure))
  (define (failure-code failure) (stream/failure-code failure))
  (define (failure-transferred failure) (stream/failure-transferred failure)))
