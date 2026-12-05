#include <stdio.h>
#include <string.h>

#define NAME_MAX_LEN 32

int set_name(char *dst, size_t dst_len, const char *src) {
    size_t n = strnlen(src, dst_len);
    if (n >= dst_len) return -1;          /* reject, do not truncate silently */
    memcpy(dst, src, n);
    dst[n] = '\0';
    return 0;
}

int main(int argc, char **argv) {
    char name[NAME_MAX_LEN];
    if (argc > 1 && set_name(name, sizeof name, argv[1]) == 0)
        printf("hello %s\n", name);
    return 0;
}
