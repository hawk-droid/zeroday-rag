/* Minimal WebSocket frame decoder used by an embedded device's status page. */
#include <stdint.h>
#include <string.h>

#define MAX_PAYLOAD 4096

struct ws_msg {
    uint8_t opcode;
    uint32_t len;
    uint8_t data[MAX_PAYLOAD];
};

int ws_decode(const uint8_t *buf, size_t n, struct ws_msg *msg)
{
    size_t pos = 2;
    uint64_t len;
    const uint8_t *mask;

    if (n < 2)
        return -1;
    msg->opcode = buf[0] & 0x0f;
    len = buf[1] & 0x7f;
    if (len == 126) {
        if (n < 4)
            return -1;
        len = ((uint64_t)buf[2] << 8) | buf[3];
        pos = 4;
    } else if (len == 127) {
        return -1;          /* large frames are not supported */
    }
    if (!(buf[1] & 0x80))
        return -1;          /* client frames must be masked */
    if (n < pos + 4 + len)
        return -1;
    mask = buf + pos;
    pos += 4;
    for (uint64_t i = 0; i < len; i++)
        msg->data[i] = buf[pos + i] ^ mask[i % 4];
    msg->len = (uint32_t)len;
    return 0;
}
