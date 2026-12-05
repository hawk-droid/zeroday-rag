#include <stdlib.h>
#include <string.h>

/* Duplicates a client-supplied buffer of n bytes. */
unsigned char *dup_buffer(const unsigned char *src, size_t n) {
    if (n == 0 || n > 1 << 20) return NULL;
    unsigned char *dst = malloc(n);
    if (!dst) return NULL;
    memcpy(dst, src, n);
    return dst;
}
