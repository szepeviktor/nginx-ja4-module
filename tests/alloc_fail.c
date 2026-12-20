/* Test-only linker wrappers: never linked into release modules. */
#include <ngx_config.h>
#include <ngx_core.h>
#include <stdio.h>
#include <stdlib.h>

void *__real_malloc(size_t size);
void __real_free(void *ptr);
void *__real_ngx_pcalloc(ngx_pool_t *pool, size_t size);
void *__real_ngx_pnalloc(ngx_pool_t *pool, size_t size);
int __real_SSL_client_hello_get1_extensions_present(SSL *ssl, int **out,
    size_t *count);
void __real_CRYPTO_free(void *ptr, const char *file, int line);

static unsigned attempts;

static void record(const char *event, void *ptr)
{
    FILE *trace = fopen(getenv("JA4_TEST_TRACE"), "a");
    if (trace == NULL) abort();
    fprintf(trace, "%s %p\n", event, ptr);
    if (fclose(trace) != 0) abort();
}

static int fail(void)
{
    unsigned target = (unsigned)strtoul(getenv("JA4_TEST_FAIL_AT"), NULL, 10);
    if (++attempts != target) return 0;
    record("fail", NULL);
    return 1;
}

void *__wrap_malloc(size_t size)
{
    void *ptr;
    if (fail()) return NULL;
    ptr = __real_malloc(size);
    if (ptr != NULL) record("alloc", ptr);
    return ptr;
}

void __wrap_free(void *ptr)
{
    if (ptr != NULL) record("free", ptr);
    __real_free(ptr);
}

void *__wrap_ngx_pcalloc(ngx_pool_t *pool, size_t size)
{
    return fail() ? NULL : __real_ngx_pcalloc(pool, size);
}

void *__wrap_ngx_pnalloc(ngx_pool_t *pool, size_t size)
{
    return fail() ? NULL : __real_ngx_pnalloc(pool, size);
}

int __wrap_SSL_client_hello_get1_extensions_present(SSL *ssl, int **out,
    size_t *count)
{
    int ok;
    if (fail()) return 0;
    ok = __real_SSL_client_hello_get1_extensions_present(ssl, out, count);
    if (ok && *out != NULL) record("alloc", *out);
    return ok;
}

void __wrap_CRYPTO_free(void *ptr, const char *file, int line)
{
    if (ptr != NULL) record("free", ptr);
    __real_CRYPTO_free(ptr, file, line);
}
