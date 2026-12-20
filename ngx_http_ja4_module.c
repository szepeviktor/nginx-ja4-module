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
#if (nginx_version >= 1025000) || (NGX_QUIC)
    if (c->type == SOCK_DGRAM) {
#if (NGX_QUIC)
        transport = 'q';
#else
        /* A --with-compat mismatch must never label QUIC as TCP. */
        return;
#endif
    }
#endif

    result = ngx_pcalloc(c->pool, sizeof(*result));
    if (result == NULL || !SSL_set_ex_data(ssl, ngx_http_ja4_index, result)) {
        return;
    }
    /* Even a failed parse marks the initial hello as seen. Keep it across HRR. */
    if (!ja4_compute_transport(message, length, transport, &computed)) {
        return;
    }

    ngx_http_ja4_store(c, result, &computed);
}

#if (NGX_JA4_COMPAT)

/* nginx's QUIC adapter feeds plaintext handshake records through a memory
 * BIO and owns the SSL message callback. Observe reads from that BIO before
 * OpenSSL filters unknown extensions out of its ClientHello accessors. */
typedef struct {
    ja4_result result;
    ngx_connection_t *connection;
    u_char record[SSL3_RT_HEADER_LENGTH];
    size_t record_used, remaining;
    u_char header[4];
    u_char *message;
    size_t used, length;
} ngx_http_ja4_capture_t;

typedef void (*ngx_http_ja4_info_pt)(const SSL *, int, int);
static int ngx_http_ja4_info_index = -1;

/* BIO reads, record boundaries and handshake boundaries are independent.
 * Return 1 only while more bytes of the first ClientHello are needed. */
static int
ngx_http_ja4_feed(ngx_http_ja4_capture_t *s, const u_char *p, size_t len)
{
    size_t n;
    ja4_result computed;

    while (len) {
        if (s->remaining == 0) {
            n = ngx_min(len, sizeof(s->record) - s->record_used);
            ngx_memcpy(s->record + s->record_used, p, n);
            s->record_used += n;
            p += n;
            len -= n;
            if (s->record_used < sizeof(s->record)) {
                return 1;
            }
            if (s->record[0] != SSL3_RT_HANDSHAKE) {
                return 0;
            }
            s->remaining = (s->record[3] << 8) | s->record[4];
            s->record_used = 0;
            continue;
        }

        n = ngx_min(len, s->remaining);
        if (s->message == NULL) {
            n = ngx_min(n, sizeof(s->header) - s->used);
            ngx_memcpy(s->header + s->used, p, n);
            s->used += n;
            if (s->used == sizeof(s->header)) {
                s->length = 4 + ((size_t) s->header[1] << 16)
                            + (s->header[2] << 8) + s->header[3];
                if (s->header[0] != SSL3_MT_CLIENT_HELLO
                    || s->length <= 4 || s->length > JA4_MAX_MESSAGE)
                {
                    return 0;
                }
                s->message = ngx_pnalloc(s->connection->pool, s->length);
                if (s->message == NULL) {
                    return 0;
                }
                ngx_memcpy(s->message, s->header, sizeof(s->header));
            }
        } else {
            n = ngx_min(n, s->length - s->used);
            ngx_memcpy(s->message + s->used, p, n);
            s->used += n;
            if (s->used == s->length) {
                if (ja4_compute_transport(s->message, s->length, 'q', &computed)) {
                    ngx_http_ja4_store(s->connection, &s->result, &computed);
                }
                return 0;
            }
        }
        p += n;
        len -= n;
        s->remaining -= n;
    }
    return 1;
}

static long
ngx_http_ja4_read(BIO *bio, int op, const char *data, size_t len,
    int argi, long argl, int ret, size_t *processed)
{
    ngx_http_ja4_capture_t *s;
    (void) len; (void) argi; (void) argl;

    if (op == (BIO_CB_READ | BIO_CB_RETURN) && ret > 0) {
        s = (ngx_http_ja4_capture_t *) BIO_get_callback_arg(bio);
        if (!ngx_http_ja4_feed(s, (const u_char *) data, *processed)) {
            BIO_set_callback_ex(bio, NULL);
            BIO_set_callback_arg(bio, NULL);
            /* Large buffers can be released now. The pool also covers
             * connections closed partway through a handshake. */
            if (s->message != NULL && s->length > s->connection->pool->max) {
                ngx_pfree(s->connection->pool, s->message);
            }
        }
    }
    return ret;
}

static void
ngx_http_ja4_info(const SSL *ssl, int where, int ret)
{
    ngx_http_ja4_info_pt *previous;
    ngx_connection_t *c;
    ngx_http_ja4_capture_t *s;
    BIO *bio;

    previous = SSL_CTX_get_ex_data(SSL_get_SSL_CTX(ssl), ngx_http_ja4_info_index);
    if (previous != NULL && *previous != NULL) {
        (*previous)(ssl, where, ret);
    }
    if (!(where & SSL_CB_HANDSHAKE_START)) {
        return;
    }
    c = ngx_ssl_get_connection(ssl);
    if (c == NULL || c->pool == NULL || c->type != SOCK_DGRAM
        || SSL_get_ex_data(ssl, ngx_http_ja4_index) != NULL)
    {
        return;
    }
    bio = SSL_get_rbio(ssl);
    if (bio == NULL || BIO_method_type(bio) != BIO_TYPE_MEM
        || BIO_get_callback_ex(bio) != NULL || BIO_get_callback_arg(bio) != NULL)
    {
        return;
    }
    s = ngx_pcalloc(c->pool, sizeof(*s));
    if (s == NULL || !SSL_set_ex_data(c->ssl->connection, ngx_http_ja4_index,
                                      &s->result))
    {
        return;
    }
    s->connection = c;
    BIO_set_callback_arg(bio, (char *) s);
    BIO_set_callback_ex(bio, ngx_http_ja4_read);
}

/* Keep the original callback per context, including across reloads. */
static ngx_int_t
ngx_http_ja4_wrap_info(ngx_conf_t *cf, SSL_CTX *ctx)
{
    ngx_http_ja4_info_pt *previous;

    if (SSL_CTX_get_info_callback(ctx) == ngx_http_ja4_info) {
        return NGX_OK;
    }
    if (ngx_http_ja4_info_index == -1) {
        ngx_http_ja4_info_index = SSL_CTX_get_ex_new_index(0, NULL, NULL,
                                                          NULL, NULL);
        if (ngx_http_ja4_info_index == -1) {
            return NGX_ERROR;
        }
    }
    previous = ngx_palloc(cf->pool, sizeof(*previous));
    if (previous == NULL
        || !SSL_CTX_set_ex_data(ctx, ngx_http_ja4_info_index, previous))
    {
        return NGX_ERROR;
    }
    *previous = SSL_CTX_get_info_callback(ctx);
    SSL_CTX_set_info_callback(ctx, ngx_http_ja4_info);
    return NGX_OK;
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
#if !(NGX_QUIC) && (nginx_version >= 1025000)
    ngx_http_conf_port_t *ports;
#endif
    ngx_uint_t i;

    if (ngx_http_ja4_index == -1) {
        ngx_http_ja4_index = SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);
        if (ngx_http_ja4_index == -1) {
            return NGX_ERROR;
        }
    }
    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);
#if !(NGX_QUIC) && (nginx_version >= 1025000)
    /* nginx 1.25 added HTTP datagram listeners. --with-compat allows a
     * module built without QUIC to load into an HTTP/3 server. */
    if (cmcf->ports != NULL) {
        ports = cmcf->ports->elts;
        for (i = 0; i < cmcf->ports->nelts; i++) {
            if (ports[i].type == SOCK_DGRAM) {
                ngx_conf_log_error(NGX_LOG_WARN, cf, 0,
                    "JA4 HTTP/3 capture disabled for QUIC listeners, "
                    "rebuild ngx_http_ja4_module with --with-http_v3_module");
                break;
            }
        }
    }
#endif
    servers = cmcf->servers.elts;
    for (i = 0; i < cmcf->servers.nelts; i++) {
        sslcf = ngx_http_conf_get_module_srv_conf(servers[i],
                                                ngx_http_ssl_module);
        if (sslcf->ssl.ctx != NULL) {
            SSL_CTX_set_msg_callback(sslcf->ssl.ctx, ngx_http_ja4_observe);
            SSL_CTX_set_msg_callback_arg(sslcf->ssl.ctx, NULL);
#if (NGX_JA4_COMPAT)
            if (ngx_http_ja4_wrap_info(cf, sslcf->ssl.ctx) != NGX_OK) {
                return NGX_ERROR;
            }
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
