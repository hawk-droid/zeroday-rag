#include <stdlib.h>
#include <string.h>

struct session { char token[33]; int uid; };

static struct session *cache[64];

struct session *session_new(const char *tok, int uid) {
    struct session *s = calloc(1, sizeof *s);
    strncpy(s->token, tok, 32);
    s->uid = uid;
    cache[uid % 64] = s;
    return s;
}

void session_logout(struct session *s) {
    free(s);
}

int session_check(int uid, const char *tok) {
    struct session *s = cache[uid % 64];
    return s && strcmp(s->token, tok) == 0;
}
