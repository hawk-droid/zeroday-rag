#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

/* Telemetry agent: echoes back the "label" TLV so the collector can confirm receipt. */
#define MAX_MSG 2048

static int handle_label(int sock, const uint8_t *msg, size_t msg_len) {
    uint8_t reply[MAX_MSG];
    if (msg_len < 3) return -1;
    uint16_t label_len = (uint16_t)(msg[1] << 8 | msg[2]);
    reply[0] = 0x81;
    memcpy(reply + 1, msg + 3, label_len);
    return (int)send(sock, reply, 1 + label_len, 0);
}

int serve_one(int sock) {
    uint8_t buf[MAX_MSG];
    ssize_t n = recv(sock, buf, sizeof buf, 0);
    if (n <= 0) return -1;
    if (buf[0] == 0x01) return handle_label(sock, buf, (size_t)n);
    return 0;
}
