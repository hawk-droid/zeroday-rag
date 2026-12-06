/* Firmware package reader: parses a package header followed by a table of
 * section descriptors and copies the descriptors into memory. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PKG_MAGIC 0x46575041u
#define MAX_TABLE_BYTES (1u << 20)

struct pkg_header {
    uint32_t magic;
    uint32_t version;
    uint32_t count;        /* number of section descriptors */
    uint32_t reserved;
};

struct section {
    uint32_t offset;
    uint32_t size;
    uint8_t  sha256[32];
    char     name[24];
};

struct package {
    uint32_t count;
    struct section *sections;
};

static int read_exact(FILE *f, void *buf, size_t n)
{
    return fread(buf, 1, n, f) == n ? 0 : -1;
}

int pkg_load(FILE *f, struct package *pkg)
{
    struct pkg_header hdr;
    uint32_t table_bytes;

    if (read_exact(f, &hdr, sizeof hdr) != 0 || hdr.magic != PKG_MAGIC)
        return -1;

    table_bytes = hdr.count * (uint32_t)sizeof(struct section);
    if (table_bytes == 0 || table_bytes > MAX_TABLE_BYTES)
        return -1;

    pkg->sections = malloc(table_bytes);
    if (!pkg->sections)
        return -1;

    for (uint32_t i = 0; i < hdr.count; i++) {
        if (read_exact(f, &pkg->sections[i], sizeof(struct section)) != 0) {
            free(pkg->sections);
            pkg->sections = NULL;
            return -1;
        }
        pkg->sections[i].name[sizeof pkg->sections[i].name - 1] = '\0';
    }
    pkg->count = hdr.count;
    return 0;
}

void pkg_print(const struct package *pkg)
{
    for (uint32_t i = 0; i < pkg->count; i++)
        printf("%-24s off=%u size=%u\n", pkg->sections[i].name,
               pkg->sections[i].offset, pkg->sections[i].size);
}

int main(int argc, char **argv)
{
    struct package pkg = {0};
    FILE *f;

    if (argc != 2) {
        fprintf(stderr, "usage: %s package.bin\n", argv[0]);
        return 2;
    }
    f = fopen(argv[1], "rb");
    if (!f) {
        perror("fopen");
        return 1;
    }
    if (pkg_load(f, &pkg) != 0) {
        fprintf(stderr, "invalid package\n");
        fclose(f);
        return 1;
    }
    pkg_print(&pkg);
    free(pkg.sections);
    fclose(f);
    return 0;
}
