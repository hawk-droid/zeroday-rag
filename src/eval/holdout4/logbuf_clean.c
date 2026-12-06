/* Ring of log records received from a UDP socket. Each datagram is
 * [u16 length][payload]; the payload is copied into a fixed record. */
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>

#define REC_MAX 200
#define RING 64

struct record {
    uint16_t len;
    char data[REC_MAX];
};

static struct record ring[RING];
static unsigned head;

int store_datagram(const uint8_t *pkt, size_t pkt_len)
{
    uint16_t len;

    if (pkt_len < 2)
        return -1;
    len = (uint16_t)((pkt[0] << 8) | pkt[1]);
    if (len > pkt_len - 2 || len > REC_MAX)
        return -1;
    struct record *r = &ring[head % RING];
    memcpy(r->data, pkt + 2, len);
    r->len = len;
    head++;
    return 0;
}

int pump(int sock)
{
    uint8_t buf[512];
    ssize_t n = recv(sock, buf, sizeof buf, 0);
    if (n <= 0)
        return -1;
    return store_datagram(buf, (size_t)n);
}
