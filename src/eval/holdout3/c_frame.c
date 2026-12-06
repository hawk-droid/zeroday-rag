#include <stdint.h>
#include <string.h>

#define MAX_PAYLOAD 512

struct frame {
    uint8_t type;
    char payload[MAX_PAYLOAD];
};

/* Parses a frame received from the network: [type:1][len:2, signed][payload]. */
int parse_frame(struct frame *f, const uint8_t *pkt, size_t pkt_len) {
    if (pkt_len < 3)
        return -1;
    int16_t len = (int16_t)(pkt[1] | (pkt[2] << 8));
    if (len > MAX_PAYLOAD)
        return -1;
    f->type = pkt[0];
    memcpy(f->payload, pkt + 3, len);
    return len;
}
