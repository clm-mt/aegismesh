/* KeyWitness shim for STOCK nginx (or any server on OpenSSL >= 3.2), loaded with LD_PRELOAD.
 * No rebuild of nginx or OpenSSL. Research prototype (CLM Labs), ADR-0012.
 *
 * 1. RFC 7250: declares server certificate types {RawPublicKey, X.509}. Clients that ask for a
 *    raw key get the bare SubjectPublicKeyInfo of the configured key; everyone else gets the
 *    ordinary certificate chain, unchanged.
 * 2. In-band proof: when the client sent the KeyWitness evidence request (extension 0xFF4B, private-use range,
 *    experimental, not IANA-assigned) in its ClientHello, the current witness-signed proof
 *    (written by keywitness-agent) is sent in the TLS 1.3 CertificateEntry of the end entity
 *    (OpenSSL builds raw-key entries under context SSL_EXT_TLS1_3_RAW_PUBLIC_KEY).
 *    The proof is re-read per handshake, so agent refreshes apply without a reload.
 *    KEYWITNESS_PROOF overrides the path (default /srv/keywitness/.well-known/keywitness).
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <openssl/ssl.h>

#define KEYWITNESS_EXT 0xFF4B
#define KEYWITNESS_MAX 60000 /* fits a 16-bit extension length with headroom */

static int keywitness_add(SSL *s, unsigned int type, unsigned int context, const unsigned char **out,
                     size_t *outlen, X509 *x, size_t chainidx, int *al, void *arg)
{
    (void)s; (void)type; (void)x; (void)al; (void)arg;
    if (!(context & (SSL_EXT_TLS1_3_CERTIFICATE | SSL_EXT_TLS1_3_RAW_PUBLIC_KEY)) || chainidx != 0)
        return 0; /* nothing to send */
    const char *path = getenv("KEYWITNESS_PROOF");
    FILE *f = fopen(path ? path : "/srv/keywitness/.well-known/keywitness", "rb");
    if (!f)
        return 0; /* no proof: client fails closed (NoEvidence) or uses /.well-known */
    unsigned char *buf = malloc(KEYWITNESS_MAX);
    size_t n = buf ? fread(buf, 1, KEYWITNESS_MAX, f) : 0;
    int more = fgetc(f) != EOF;
    fclose(f);
    if (!buf || n == 0 || more) {
        free(buf);
        return 0;
    }
    *out = buf;
    *outlen = n;
    return 1;
}

static void keywitness_free(SSL *s, unsigned int type, unsigned int context, const unsigned char *out, void *arg)
{
    (void)s; (void)type; (void)context; (void)arg;
    free((void *)out);
}

static int keywitness_parse(SSL *s, unsigned int type, unsigned int context, const unsigned char *in,
                       size_t inlen, X509 *x, size_t chainidx, int *al, void *arg)
{
    (void)s; (void)type; (void)context; (void)in; (void)x; (void)chainidx; (void)arg;
    if (inlen != 0) { /* the request is empty by definition */
        *al = SSL_AD_DECODE_ERROR;
        return 0;
    }
    return 1;
}

SSL_CTX *SSL_CTX_new(const SSL_METHOD *meth)
{
    static SSL_CTX *(*real)(const SSL_METHOD *);
    if (!real)
        real = (SSL_CTX * (*)(const SSL_METHOD *)) dlsym(RTLD_NEXT, "SSL_CTX_new");
    SSL_CTX *ctx = real(meth);
    if (ctx) {
        static const unsigned char types[] = { TLSEXT_cert_type_rpk, TLSEXT_cert_type_x509 };
        SSL_CTX_set1_server_cert_type(ctx, types, sizeof(types));
        SSL_CTX_add_custom_ext(ctx, KEYWITNESS_EXT,
                               SSL_EXT_TLS1_3_ONLY | SSL_EXT_CLIENT_HELLO | SSL_EXT_TLS1_3_CERTIFICATE |
                                   SSL_EXT_TLS1_3_RAW_PUBLIC_KEY,
                               keywitness_add, keywitness_free, NULL, keywitness_parse, NULL);
    }
    return ctx;
}
