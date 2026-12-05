#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

struct record { uint32_t id; char name[60]; };

/* Loads a record file uploaded by a user: header = record count, then records. */
struct record *load_records(FILE *f, uint32_t *out_count) {
    uint32_t count;
    if (fread(&count, sizeof count, 1, f) != 1) return NULL;
    struct record *recs = malloc(count * sizeof(struct record));
    if (!recs) return NULL;
    for (uint32_t i = 0; i < count; i++) {
        if (fread(&recs[i], sizeof(struct record), 1, f) != 1) break;
    }
    *out_count = count;
    return recs;
}
