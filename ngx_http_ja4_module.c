/* JA4 for incoming HTTP TLS connections; shares the Apache module's parser. */
#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include <ngx_http_ssl_module.h>
#include <stdlib.h>
#include "ja4.h"

#if (NGX_QUIC)
#include <ngx_event_quic.h>
#endif

/* Select exactly one QUIC capture path at compile time. */
#if (NGX_QUIC) && !(NGX_JA4_QUIC_NATIVE) && (NGX_QUIC_OPENSSL_COMPAT)
#define NGX_JA4_COMPAT 1
#else
#define NGX_JA4_COMPAT 0
#endif

static int ngx_http_ja4_index = -1;

static void
ngx_http_ja4_store(ngx_connection_t *c, ja4_result *result, ja4_result *computed)
{
    size_t size = ngx_strlen(computed->raw) + 1;

    result->raw = ngx_pnalloc(c->pool, size);
    if (result->raw != NULL) {
        ngx_memcpy(result->fingerprint, computed->fingerprint,
                   sizeof(result->fingerprint));
        ngx_memcpy(result->raw, computed->raw, size);
    }
    free(computed->raw);
}

/* Keep the result in the connection pool, which outlives the SSL object.
 * OpenSSL ex_data free callbacks remain registered process-wide even after
 * a reload unloads the module, so they must not point into this module. */
static void
ngx_http_ja4_observe(int write_p, int version, int content_type,
    const void *buffer, size_t length, SSL *ssl, void *arg)
{
    const unsigned char *message = buffer;
    ngx_connection_t *c;
    ja4_result *result, computed;
    char transport = 't';
    (void) version; (void) arg;

    if (write_p || content_type != SSL3_RT_HANDSHAKE || length == 0
        || message[0] != SSL3_MT_CLIENT_HELLO
        || SSL_get_ex_data(ssl, ngx_http_ja4_index) != NULL)
    {
        return;
    }

    c = ngx_ssl_get_connection(ssl);
    if (c == NULL || c->pool == NULL) {
        return;
    }

    result = ngx_pcalloc(c->pool, sizeof(*result));
    if (result == NULL || !SSL_set_ex_data(ssl, ngx_http_ja4_index, result)) {
        return;
    }
#if (NGX_QUIC)
    if (c->type == SOCK_DGRAM) {
        transport = 'q';
    }
#endif
    /* Even a failed parse marks the initial hello as seen. Keep it across HRR. */
    if (!ja4_compute_transport(message, length, transport, &computed)) {
        return;
    }

    ngx_http_ja4_store(c, result, &computed);
}

#if (NGX_JA4_COMPAT)

/* The compatibility adapter owns the per-SSL message callback. Reconstruct
 * the same handshake from OpenSSL's ClientHello accessors instead, without
 * touching that adapter. All returned field pointers are borrowed. */
static int
ngx_http_ja4_compat_compute(SSL *ssl, ja4_result *result)
{
    const unsigned char *random, *session, *ciphers, *compression, *data;
    unsigned char *message = NULL, *p;
    size_t random_n, session_n, ciphers_n, compression_n, count, n, i;
    size_t extensions_n = 0, length;
    unsigned version;
    int *types = NULL, ok = 0;

    random_n = SSL_client_hello_get0_random(ssl, &random);
    session_n = SSL_client_hello_get0_session_id(ssl, &session);
    ciphers_n = SSL_client_hello_get0_ciphers(ssl, &ciphers);
    compression_n = SSL_client_hello_get0_compression_methods(ssl, &compression);
    if (random_n != 32 || session_n > 32 || ciphers_n > 65535
        || compression_n > 255)
    {
        return 0;
    }
    if (!SSL_client_hello_get1_extensions_present(ssl, &types, &count)) {
        return 0;
    }
    for (i = 0; i < count; i++) {
        if (!SSL_client_hello_get0_ext(ssl, (unsigned) types[i], &data, &n)
            || n > 65531 || extensions_n > 65535 - 4 - n)
        {
            goto done;
        }
        extensions_n += 4 + n;
    }
    length = 4 + 2 + 32 + 1 + session_n + 2 + ciphers_n
             + 1 + compression_n + 2 + extensions_n;
    if (length > 131072) {
        goto done;
    }
    message = malloc(length);
    if (message == NULL) {
        goto done;
    }
    p = message;
    *p++ = SSL3_MT_CLIENT_HELLO;
    *p++ = (unsigned char) ((length - 4) >> 16);
    *p++ = (unsigned char) ((length - 4) >> 8);
    *p++ = (unsigned char) (length - 4);
    version = SSL_client_hello_get0_legacy_version(ssl);
    *p++ = (unsigned char) (version >> 8); *p++ = (unsigned char) version;
    p = ngx_cpymem(p, random, random_n);
    *p++ = (unsigned char) session_n;
    if (session_n) p = ngx_cpymem(p, session, session_n);
    *p++ = (unsigned char) (ciphers_n >> 8); *p++ = (unsigned char) ciphers_n;
    if (ciphers_n) p = ngx_cpymem(p, ciphers, ciphers_n);
    *p++ = (unsigned char) compression_n;
    if (compression_n) p = ngx_cpymem(p, compression, compression_n);
    *p++ = (unsigned char) (extensions_n >> 8);
    *p++ = (unsigned char) extensions_n;
    for (i = 0; i < count; i++) {
        if (!SSL_client_hello_get0_ext(ssl, (unsigned) types[i], &data, &n)) {
            goto done;
        }
        *p++ = (unsigned char) (types[i] >> 8);
        *p++ = (unsigned char) types[i];
        *p++ = (unsigned char) (n >> 8); *p++ = (unsigned char) n;
        if (n) p = ngx_cpymem(p, data, n);
    }
    ok = ja4_compute_transport(message, length, 'q', result);
done:
    free(message);
    OPENSSL_free(types);
    return ok;
}

static int
ngx_http_ja4_client_hello(SSL *ssl, int *alert, void *arg)
{
    ngx_connection_t *c = ngx_ssl_get_connection(ssl);
    ja4_result *result, computed;

    if (c != NULL && c->pool != NULL && c->type == SOCK_DGRAM
        && SSL_get_ex_data(ssl, ngx_http_ja4_index) == NULL)
    {
        result = ngx_pcalloc(c->pool, sizeof(*result));
        if (result != NULL && SSL_set_ex_data(ssl, ngx_http_ja4_index, result)
            && ngx_http_ja4_compat_compute(ssl, &computed))
        {
            ngx_http_ja4_store(c, result, &computed);
        }
    }
#if (NGX_JA4_NGINX_CLIENT_HELLO)
    return ngx_ssl_client_hello_callback(ssl, alert, arg);
#else
    (void) alert; (void) arg;
    return SSL_CLIENT_HELLO_SUCCESS;
#endif
}

#endif /* NGX_JA4_COMPAT */

static ngx_int_t
ngx_http_ja4_variable(ngx_http_request_t *r, ngx_http_variable_value_t *v,
    uintptr_t raw)
{
    ja4_result *result;
    char *value;

    v->not_found = 1;
    if (r->connection->ssl == NULL) {
        return NGX_OK;
    }
    result = SSL_get_ex_data(r->connection->ssl->connection,
                             ngx_http_ja4_index);
    if (result == NULL || result->raw == NULL) {
        return NGX_OK;
    }
    value = raw ? result->raw : result->fingerprint;
    v->data = (u_char *) value;
    v->len = ngx_strlen(value);
    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;
    return NGX_OK;
}

static ngx_int_t
ngx_http_ja4_variables(ngx_conf_t *cf)
{
    ngx_http_variable_t *variable;
    ngx_str_t names[] = { ngx_string("ja4"), ngx_string("ja4_raw") };
    ngx_uint_t i;

    for (i = 0; i < 2; i++) {
        variable = ngx_http_add_variable(cf, &names[i], 0);
        if (variable == NULL) {
            return NGX_ERROR;
        }
        variable->get_handler = ngx_http_ja4_variable;
        variable->data = i;
    }
    return NGX_OK;
}

static ngx_int_t
ngx_http_ja4_init(ngx_conf_t *cf)
{
    ngx_http_core_main_conf_t *cmcf;
    ngx_http_core_srv_conf_t **servers;
    ngx_http_ssl_srv_conf_t *sslcf;
    ngx_uint_t i;

    if (ngx_http_ja4_index == -1) {
        ngx_http_ja4_index = SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);
        if (ngx_http_ja4_index == -1) {
            return NGX_ERROR;
        }
    }
    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);
    servers = cmcf->servers.elts;
    for (i = 0; i < cmcf->servers.nelts; i++) {
        sslcf = ngx_http_conf_get_module_srv_conf(servers[i],
                                                ngx_http_ssl_module);
        if (sslcf->ssl.ctx != NULL) {
            SSL_CTX_set_msg_callback(sslcf->ssl.ctx, ngx_http_ja4_observe);
            SSL_CTX_set_msg_callback_arg(sslcf->ssl.ctx, NULL);
#if (NGX_JA4_COMPAT)
            SSL_CTX_set_client_hello_cb(sslcf->ssl.ctx,
                                      ngx_http_ja4_client_hello, NULL);
#endif
        }
    }
    return NGX_OK;
}

static ngx_http_module_t ngx_http_ja4_context = {
    ngx_http_ja4_variables, ngx_http_ja4_init,
    NULL, NULL, NULL, NULL, NULL, NULL
};

ngx_module_t ngx_http_ja4_module = {
    NGX_MODULE_V1,
    &ngx_http_ja4_context,
    NULL,
    NGX_HTTP_MODULE,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    NGX_MODULE_V1_PADDING
};
