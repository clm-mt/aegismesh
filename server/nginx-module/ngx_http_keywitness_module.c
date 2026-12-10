/* KeyWitness for nginx: one directive instead of the LD_PRELOAD shim (ROADMAP G7).
 * Research prototype (CLM Labs). Needs nginx built with OpenSSL >= 3.2 (RFC 7250 support).
 *
 *     load_module modules/ngx_http_keywitness_module.so;
 *     server {
 *         listen 443 ssl;
 *         keywitness_proof /var/lib/keywitness-agent/.well-known/keywitness;
 *         ...
 *     }
 *
 * For every TLS server block with `keywitness_proof`:
 *  1. RFC 7250: the server accepts certificate types {RawPublicKey, X.509}. Clients that ask for a
 *     raw key get the bare SubjectPublicKeyInfo of the configured certificate's key; everyone else
 *     gets the ordinary certificate chain, unchanged.
 *  2. In-band proof: when the ClientHello carries the (empty) KeyWitness evidence request
 *     (extension 0xFF4B, private-use, not IANA-assigned), the current proof file is sent in the
 *     TLS 1.3 CertificateEntry of the end-entity certificate or raw key. The file is re-read per
 *     handshake, so keywitness-agent refreshes need no reload.
 * If any server block has the directive, raw keys and the extension are enabled on every TLS
 * server block of the http{} block (OpenSSL negotiates them before SNI picks the block); only
 * blocks with the directive send a proof.
 */
#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#if !(defined OPENSSL_VERSION_NUMBER && OPENSSL_VERSION_NUMBER >= 0x30200000L)
#error "ngx_http_keywitness_module needs OpenSSL >= 3.2 (RFC 7250 raw public keys)"
#endif

#define KEYWITNESS_EXT 0xFF4B
#define KEYWITNESS_MAX 60000 /* fits a 16-bit extension length with headroom */

typedef struct {
    ngx_str_t proof; /* NUL-terminated path, or empty */
} ngx_http_keywitness_srv_conf_t;

static void *ngx_http_keywitness_create_srv_conf(ngx_conf_t *cf);
static char *ngx_http_keywitness_merge_srv_conf(ngx_conf_t *cf, void *parent, void *child);
static ngx_int_t ngx_http_keywitness_init(ngx_conf_t *cf);

static ngx_command_t ngx_http_keywitness_commands[] = {
    { ngx_string("keywitness_proof"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_CONF_TAKE1,
      ngx_conf_set_str_slot,
      NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_http_keywitness_srv_conf_t, proof),
      NULL },
    ngx_null_command
};

static ngx_http_module_t ngx_http_keywitness_module_ctx = {
    NULL,                                 /* preconfiguration */
    ngx_http_keywitness_init,             /* postconfiguration */
    NULL, NULL,                           /* main conf */
    ngx_http_keywitness_create_srv_conf,
    ngx_http_keywitness_merge_srv_conf,
    NULL, NULL                            /* loc conf */
};

ngx_module_t ngx_http_keywitness_module = {
    NGX_MODULE_V1,
    &ngx_http_keywitness_module_ctx,
    ngx_http_keywitness_commands,
    NGX_HTTP_MODULE,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    NGX_MODULE_V1_PADDING
};

static void *
ngx_http_keywitness_create_srv_conf(ngx_conf_t *cf)
{
    /* ngx_pcalloc: proof = { 0, NULL }, i.e. unset */
    return ngx_pcalloc(cf->pool, sizeof(ngx_http_keywitness_srv_conf_t));
}

static char *
ngx_http_keywitness_merge_srv_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_http_keywitness_srv_conf_t *prev = parent, *conf = child;
    u_char                         *p;

    ngx_conf_merge_str_value(conf->proof, prev->proof, "");
    if (conf->proof.len && conf->proof.data[conf->proof.len] != '\0') {
        /* make a NUL-terminated copy for fopen() */
        p = ngx_pnalloc(cf->pool, conf->proof.len + 1);
        if (p == NULL) {
            return NGX_CONF_ERROR;
        }
        ngx_memcpy(p, conf->proof.data, conf->proof.len);
        p[conf->proof.len] = '\0';
        conf->proof.data = p;
    }
    return NGX_CONF_OK;
}

/* ex_data slot holding each SSL_CTX's module conf (index chosen once per process). */
static int ngx_http_keywitness_ex_index = -1;

static int
keywitness_add(SSL *s, unsigned int type, unsigned int context, const unsigned char **out,
               size_t *outlen, X509 *x, size_t chainidx, int *al, void *arg)
{
    SSL_CTX                        *ctx;
    ngx_http_keywitness_srv_conf_t *conf;
    FILE                           *f;
    unsigned char                  *buf;
    size_t                          n;
    int                             more;

    (void) type; (void) x; (void) al; (void) arg;
    if (!(context & (SSL_EXT_TLS1_3_CERTIFICATE | SSL_EXT_TLS1_3_RAW_PUBLIC_KEY)) || chainidx != 0) {
        return 0;
    }
    /* After SNI the connection uses the matching server block's SSL_CTX. */
    ctx = SSL_get_SSL_CTX(s);
    conf = ctx ? SSL_CTX_get_ex_data(ctx, ngx_http_keywitness_ex_index) : NULL;
    if (conf == NULL || conf->proof.len == 0) {
        return 0;
    }
    f = fopen((const char *) conf->proof.data, "rb");
    if (f == NULL) {
        return 0; /* no proof yet: the client fails closed or fetches /.well-known/keywitness */
    }
    buf = malloc(KEYWITNESS_MAX);
    n = buf ? fread(buf, 1, KEYWITNESS_MAX, f) : 0;
    more = fgetc(f) != EOF;
    fclose(f);
    if (buf == NULL || n == 0 || more) {
        free(buf);
        return 0;
    }
    *out = buf;
    *outlen = n;
    return 1;
}

static void
keywitness_free(SSL *s, unsigned int type, unsigned int context, const unsigned char *out, void *arg)
{
    (void) s; (void) type; (void) context; (void) arg;
    free((void *) out);
}

static int
keywitness_parse(SSL *s, unsigned int type, unsigned int context, const unsigned char *in,
                 size_t inlen, X509 *x, size_t chainidx, int *al, void *arg)
{
    (void) s; (void) type; (void) context; (void) in; (void) x; (void) chainidx; (void) arg;
    if (inlen != 0) { /* the request is empty by definition */
        *al = SSL_AD_DECODE_ERROR;
        return 0;
    }
    return 1;
}

static ngx_int_t
ngx_http_keywitness_init(ngx_conf_t *cf)
{
    static const unsigned char        types[] = { TLSEXT_cert_type_rpk, TLSEXT_cert_type_x509 };
    ngx_http_core_main_conf_t        *cmcf;
    ngx_http_core_srv_conf_t        **cscfp;
    ngx_http_ssl_srv_conf_t          *sscf;
    ngx_http_keywitness_srv_conf_t   *kcf;
    ngx_uint_t                        s;
    ngx_uint_t                        any = 0;

    if (ngx_http_keywitness_ex_index == -1) {
        ngx_http_keywitness_ex_index = SSL_CTX_get_ex_new_index(0, NULL, NULL, NULL, NULL);
        if (ngx_http_keywitness_ex_index == -1) {
            return NGX_ERROR;
        }
    }
    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);
    cscfp = cmcf->servers.elts;
    /* OpenSSL negotiates the certificate type on the listening socket's default server block,
       before SNI selects the block: if any block has a proof, every TLS block accepts raw-key
       requests (only KeyWitness clients ask; blocks without a proof send none, and those
       clients fail closed). */
    for (s = 0; s < cmcf->servers.nelts; s++) {
        kcf = cscfp[s]->ctx->srv_conf[ngx_http_keywitness_module.ctx_index];
        any |= kcf->proof.len != 0;
    }
    if (!any) {
        return NGX_OK;
    }
    for (s = 0; s < cmcf->servers.nelts; s++) {
        sscf = cscfp[s]->ctx->srv_conf[ngx_http_ssl_module.ctx_index];
        kcf = cscfp[s]->ctx->srv_conf[ngx_http_keywitness_module.ctx_index];
        if (sscf == NULL || sscf->ssl.ctx == NULL) {
            continue; /* not a TLS server block */
        }
        SSL_CTX_set_ex_data(sscf->ssl.ctx, ngx_http_keywitness_ex_index, kcf);
        if (!SSL_CTX_set1_server_cert_type(sscf->ssl.ctx, types, sizeof(types))) {
            ngx_ssl_error(NGX_LOG_EMERG, cf->log, 0, "keywitness: SSL_CTX_set1_server_cert_type() failed");
            return NGX_ERROR;
        }
        if (!SSL_CTX_add_custom_ext(sscf->ssl.ctx, KEYWITNESS_EXT,
                                    SSL_EXT_TLS1_3_ONLY | SSL_EXT_CLIENT_HELLO | SSL_EXT_TLS1_3_CERTIFICATE
                                        | SSL_EXT_TLS1_3_RAW_PUBLIC_KEY,
                                    keywitness_add, keywitness_free, NULL, keywitness_parse, NULL)) {
            ngx_ssl_error(NGX_LOG_EMERG, cf->log, 0, "keywitness: SSL_CTX_add_custom_ext() failed");
            return NGX_ERROR;
        }
    }
    return NGX_OK;
}
