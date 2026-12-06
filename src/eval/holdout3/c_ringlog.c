#include <string.h>

#define SLOT_LEN 32
#define SLOTS 16

struct ringlog {
    char slots[SLOTS][SLOT_LEN];
    unsigned head;
};

/* Stores one message from a client in the next ring slot. */
void ring_put(struct ringlog *r, const char *msg, size_t len) {
    char *slot = r->slots[r->head % SLOTS];
    if (len > SLOT_LEN)
        len = SLOT_LEN;
    for (size_t i = 0; i <= len; i++)
        slot[i] = (i == len) ? '\0' : msg[i];
    r->head++;
}
