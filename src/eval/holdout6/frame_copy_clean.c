/* Serial bridge: frames from the field bus are "SOF | len (1 byte) | payload | crc8".
 * Complete frames are copied into a queue slot for the application thread. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define SOF          0x7E
#define SLOT_PAYLOAD 48
#define QUEUE_SLOTS  16

struct slot {
    uint8_t len;
    uint8_t data[SLOT_PAYLOAD];
};

static struct slot queue[QUEUE_SLOTS];
static unsigned int head;

static uint8_t crc8(const uint8_t *p, size_t n)
{
    uint8_t c = 0;
    while (n--) {
        c ^= *p++;
        for (int i = 0; i < 8; i++)
            c = (c & 0x80) ? (uint8_t)((c << 1) ^ 0x07) : (uint8_t)(c << 1);
    }
    return c;
}

/* Returns the number of bytes consumed from buf, 0 if more data is needed, -1 on a bad frame. */
int take_frame(const uint8_t *buf, size_t avail)
{
    size_t len;
    struct slot *s;

    if (avail < 2)
        return 0;
    if (buf[0] != SOF)
        return -1;
    len = buf[1];
    if (len > SLOT_PAYLOAD)
        return -1;
    if (avail < 2 + len + 1)
        return 0;
    if (crc8(buf + 2, len) != buf[2 + len])
        return -1;

    s = &queue[head % QUEUE_SLOTS];
    s->len = (uint8_t)len;
    memcpy(s->data, buf + 2, len);
    head++;
    return (int)(2 + len + 1);
}
