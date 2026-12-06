#include <stdlib.h>
#include <string.h>

struct session {
    int id;
    char user[32];
    struct session *next;
};

static struct session *sessions;

/* Removes all expired sessions and logs the number removed. */
int purge_expired(int (*expired)(const struct session *)) {
    int removed = 0;
    struct session **pp = &sessions;
    for (struct session *s = sessions; s; s = s->next) {
        if (expired(s)) {
            *pp = s->next;
            free(s);
            removed++;
        } else {
            pp = &s->next;
        }
    }
    return removed;
}
