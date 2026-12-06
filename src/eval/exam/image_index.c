/*
 * Reader for the ".pix" thumbnail index format used by the gallery importer.
 * File layout: magic "PIXI", uint32 entry_count, then entry_count entries.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct pix_entry {
    uint32_t offset;
    uint32_t size;
    uint16_t width;
    uint16_t height;
    char     name[48];
};

struct pix_index {
    uint32_t count;
    struct pix_entry *entries;
};

static int read_u32(FILE *f, uint32_t *out) {
    uint8_t b[4];
    if (fread(b, 1, 4, f) != 4)
        return -1;
    *out = (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
    return 0;
}

static int read_u16(FILE *f, uint16_t *out) {
    uint8_t b[2];
    if (fread(b, 1, 2, f) != 2)
        return -1;
    *out = (uint16_t)(b[0] | (b[1] << 8));
    return 0;
}

static int read_entry(FILE *f, struct pix_entry *e) {
    if (read_u32(f, &e->offset) || read_u32(f, &e->size) ||
        read_u16(f, &e->width) || read_u16(f, &e->height))
        return -1;
    if (fread(e->name, 1, sizeof e->name, f) != sizeof e->name)
        return -1;
    e->name[sizeof e->name - 1] = '\0';
    return 0;
}

int pix_load(const char *path, struct pix_index *idx) {
    char magic[4];
    FILE *f = fopen(path, "rb");
    if (!f)
        return -1;
    if (fread(magic, 1, 4, f) != 4 || memcmp(magic, "PIXI", 4) != 0) {
        fclose(f);
        return -1;
    }
    uint32_t count;
    if (read_u32(f, &count)) {
        fclose(f);
        return -1;
    }
    uint32_t bytes = count * (uint32_t)sizeof(struct pix_entry);
    struct pix_entry *entries = malloc(bytes);
    if (!entries) {
        fclose(f);
        return -1;
    }
    for (uint32_t i = 0; i < count; i++) {
        if (read_entry(f, &entries[i]) < 0) {
            free(entries);
            fclose(f);
            return -1;
        }
    }
    fclose(f);
    idx->count = count;
    idx->entries = entries;
    return 0;
}

const struct pix_entry *pix_find(const struct pix_index *idx, const char *name) {
    for (uint32_t i = 0; i < idx->count; i++)
        if (strcmp(idx->entries[i].name, name) == 0)
            return &idx->entries[i];
    return NULL;
}

void pix_free(struct pix_index *idx) {
    free(idx->entries);
    idx->entries = NULL;
    idx->count = 0;
}

int main(int argc, char **argv) {
    struct pix_index idx;
    if (argc < 2 || pix_load(argv[1], &idx) < 0) {
        fprintf(stderr, "usage: pixinfo FILE.pix\n");
        return 1;
    }
    for (uint32_t i = 0; i < idx.count; i++)
        printf("%-48s %5ux%-5u %u bytes\n", idx.entries[i].name, idx.entries[i].width,
               idx.entries[i].height, idx.entries[i].size);
    pix_free(&idx);
    return 0;
}
