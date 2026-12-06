#include <string.h>

#define NAME_LEN 64

struct user {
    int id;
    char name[NAME_LEN];
};

/* Copies a client-supplied name into the user record. */
int set_name(struct user *u, const char *name, size_t len) {
    if (len >= NAME_LEN)
        return -1;
    memcpy(u->name, name, len);
    u->name[len] = '\0';
    return 0;
}
