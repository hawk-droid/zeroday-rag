/* Telemetry agent: answers "echo" probes from the monitoring server so it can
 * measure round-trip time. Probe layout (network byte order):
 *   uint8  type        (0x01 = echo)
 *   uint16 claimed_len (length of the payload the server wants echoed back)
 *   uint8  payload[]   (rest of the datagram)
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <arpa/inet.h>

#define MAX_DATAGRAM 1500
#define PROBE_ECHO   0x01

struct probe_stats {
    unsigned long received;
    unsigned long answered;
    unsigned long malformed;
};

static struct probe_stats stats;

static int send_reply(int sock, const struct sockaddr_in *peer, const uint8_t *data, size_t n)
{
    ssize_t sent = sendto(sock, data, n, 0, (const struct sockaddr *)peer, sizeof(*peer));
    return sent == (ssize_t)n ? 0 : -1;
}

static int handle_echo(int sock, const struct sockaddr_in *peer, const uint8_t *dgram, size_t dgram_len)
{
    uint16_t claimed_len;
    uint8_t *reply;
    int rc;

    if (dgram_len < 3) {
        stats.malformed++;
        return -1;
    }
    claimed_len = (uint16_t)((dgram[1] << 8) | dgram[2]);

    reply = malloc(3 + (size_t)claimed_len);
    if (reply == NULL)
        return -1;
    reply[0] = PROBE_ECHO;
    reply[1] = dgram[1];
    reply[2] = dgram[2];
    memcpy(reply + 3, dgram + 3, claimed_len);

    rc = send_reply(sock, peer, reply, 3 + (size_t)claimed_len);
    free(reply);
    if (rc == 0)
        stats.answered++;
    return rc;
}

void probe_loop(int sock)
{
    uint8_t dgram[MAX_DATAGRAM];
    struct sockaddr_in peer;
    socklen_t peer_len;

    for (;;) {
        ssize_t n;
        peer_len = sizeof(peer);
        n = recvfrom(sock, dgram, sizeof(dgram), 0, (struct sockaddr *)&peer, &peer_len);
        if (n <= 0)
            continue;
        stats.received++;
        if (dgram[0] == PROBE_ECHO)
            handle_echo(sock, &peer, dgram, (size_t)n);
        else
            stats.malformed++;
    }
}
