#include <stdint.h>
#include <string.h>

#define MAX_NAME 64

/* Parses a length-prefixed name from a received packet. */
int parse_name(const uint8_t *pkt, size_t pkt_len, char out[MAX_NAME]) {
    if (pkt_len < 2) return -1;
    size_t len = (size_t)pkt[0] << 8 | pkt[1];
    if (len > pkt_len - 2 || len >= MAX_NAME) return -1;
    memcpy(out, pkt + 2, len);
    out[len] = '\0';
    return (int)len;
}
