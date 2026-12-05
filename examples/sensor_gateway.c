/*
 * sensor_gateway.c - receives framed readings from field sensors over UDP.
 * Frame: [type:1][len:2 big-endian][payload:len-4][crc:1]  (len counts the whole frame)
 * Example input for the analysis demo only; do not deploy.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>

#define MAX_READING 256

struct reading {
    char     payload[MAX_READING];
    uint32_t sensor_id;
};

static void store_reading(const struct reading *r) {
    printf("sensor %u: %s\n", r->sensor_id, r->payload);
}

static int parse_frame(const uint8_t *frame, size_t frame_len, uint32_t sensor_id) {
    struct reading r;
    if (frame_len < 3)
        return -1;
    uint16_t len = (uint16_t)((frame[1] << 8) | frame[2]);
    if (len > frame_len)
        return -1;
    size_t payload_len = len - 4;              /* header (3) + crc (1) */
    memcpy(r.payload, frame + 3, payload_len);
    r.payload[payload_len] = '\0';
    r.sensor_id = sensor_id;
    store_reading(&r);
    return 0;
}

int main(void) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(9000);
    bind(s, (struct sockaddr *)&addr, sizeof addr);
    uint8_t buf[2048];
    for (;;) {
        struct sockaddr_in from;
        socklen_t fl = sizeof from;
        ssize_t n = recvfrom(s, buf, sizeof buf, 0, (struct sockaddr *)&from, &fl);
        if (n > 0)
            parse_frame(buf, (size_t)n, ntohl(from.sin_addr.s_addr));
    }
}
