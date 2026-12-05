#include <stdlib.h>
#include <string.h>

/* Joins the program arguments into one string, removing escaping backslashes. */
char *join_args(int argc, char **argv) {
    size_t total = 1;
    for (int i = 1; i < argc; i++) total += strlen(argv[i]) + 1;
    char *out = malloc(total);
    if (!out) return NULL;
    char *to = out;
    for (int i = 1; i < argc; i++) {
        const char *from = argv[i];
        while (*from) {
            if (from[0] == '\\')
                from++;
            *to++ = *from++;
        }
        *to++ = ' ';
    }
    *to = '\0';
    return out;
}
