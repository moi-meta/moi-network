// Selected only by the tcp feature. TLS also uses the shared dialer, but a
// TLS-only project must never be able to request a cleartext session.
#define MOI_NETWORK_PLAIN 1
