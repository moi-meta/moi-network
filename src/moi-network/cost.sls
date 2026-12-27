(library (moi-network cost)
  (export perform)
  (import (chezscheme) (prefix (moi async) async/))

  (define (perform key)
    (async/perform key
      (lambda (report cancelled?)
        (case ((foreign-procedure __collect_safe "moi_network_query_cost" () int))
          [(1) 'metered]
          [(2) 'unmetered]
          [else 'unknown])))))
