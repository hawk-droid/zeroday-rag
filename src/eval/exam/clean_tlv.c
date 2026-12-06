/*
 * TLV (type-length-value) record decoder for the telemetry collector.
 * Records arrive in UDP datagrams: [type:1][len:2 big-endian][value:len].
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define MAX_VALUE 256
#define MAX_RECORDS 32

struct tlv {
    uint8_t type;
    uint16_t len;
    uint8_t value[MAX_VALUE];
};

struct datagram {
    size_t count;
    struct tlv records[MAX_RECORDS];
};

static int decode_one(const uint8_t *p, size_t avail, struct tlv *out, size_t *used) {
    if (avail < 3)
        return -1;
    uint16_t len = (uint16_t)((p[1] << 8) | p[2]);
    if (len > MAX_VALUE || len > avail - 3)
        return -1;
    out->type = p[0];
    out->len = len;
    memcpy(out->value, p + 3, len);
    *used = 3 + (size_t)len;
    return 0;
}

int decode_datagram(const uint8_t *buf, size_t n, struct datagram *d) {
    size_t off = 0;
    d->count = 0;
    while (off < n) {
        if (d->count == MAX_RECORDS)
            return -1;
        size_t used = 0;
        if (decode_one(buf + off, n - off, &d->records[d->count], &used) < 0)
            return -1;
        d->count++;
        off += used;
    }
    return 0;
}

void print_datagram(const struct datagram *d) {
    for (size_t i = 0; i < d->count; i++) {
        const struct tlv *t = &d->records[i];
        printf("type=%u len=%u first=%02x\n", t->type, t->len, t->len ? t->value[0] : 0);
    }
}
