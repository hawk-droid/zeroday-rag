/*
 * Minimal HTTP/1.1 request parser used by the embedded status server.
 * Reads one request from a connected socket and fills a request struct.
 */
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

#define MAX_REQ      8192
#define METHOD_LEN   8
#define PATH_LEN     256
#define HOST_LEN     64
#define AGENT_LEN    128

struct request {
    char method[METHOD_LEN];
    char path[PATH_LEN];
    char host[HOST_LEN];
    char agent[AGENT_LEN];
    long content_length;
    int keep_alive;
};

static void trim(char *s) {
    size_t n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1]))
        s[--n] = '\0';
}

static int parse_request_line(struct request *r, const char *line) {
    const char *sp1 = strchr(line, ' ');
    if (!sp1 || (size_t)(sp1 - line) >= METHOD_LEN)
        return -1;
    memcpy(r->method, line, sp1 - line);
    r->method[sp1 - line] = '\0';

    const char *sp2 = strchr(sp1 + 1, ' ');
    if (!sp2 || (size_t)(sp2 - sp1 - 1) >= PATH_LEN)
        return -1;
    memcpy(r->path, sp1 + 1, sp2 - sp1 - 1);
    r->path[sp2 - sp1 - 1] = '\0';
    return strncmp(sp2 + 1, "HTTP/1.", 7) == 0 ? 0 : -1;
}

static void copy_header_value(char *dst, const char *value) {
    while (*value == ' ')
        value++;
    while (*value && *value != '\r' && *value != '\n')
        *dst++ = *value++;
    *dst = '\0';
}

static int parse_header(struct request *r, const char *line) {
    const char *colon = strchr(line, ':');
    if (!colon)
        return -1;
    size_t name_len = colon - line;
    if (name_len == 4 && strncasecmp(line, "Host", 4) == 0) {
        copy_header_value(r->host, colon + 1);
    } else if (name_len == 10 && strncasecmp(line, "User-Agent", 10) == 0) {
        snprintf(r->agent, sizeof r->agent, "%s", colon + 1);
        trim(r->agent);
    } else if (name_len == 14 && strncasecmp(line, "Content-Length", 14) == 0) {
        char *end;
        long v = strtol(colon + 1, &end, 10);
        if (v < 0 || v > MAX_REQ)
            return -1;
        r->content_length = v;
    } else if (name_len == 10 && strncasecmp(line, "Connection", 10) == 0) {
        r->keep_alive = strstr(colon + 1, "keep-alive") != NULL;
    }
    return 0;
}

int read_request(int fd, struct request *r) {
    char buf[MAX_REQ + 1];
    ssize_t total = 0;
    memset(r, 0, sizeof *r);

    while (total < MAX_REQ) {
        ssize_t n = recv(fd, buf + total, MAX_REQ - total, 0);
        if (n <= 0)
            return -1;
        total += n;
        buf[total] = '\0';
        if (strstr(buf, "\r\n\r\n"))
            break;
    }

    char *saveptr = NULL;
    char *line = strtok_r(buf, "\n", &saveptr);
    if (!line || parse_request_line(r, line) < 0)
        return -1;
    while ((line = strtok_r(NULL, "\n", &saveptr)) != NULL) {
        if (line[0] == '\r' || line[0] == '\0')
            break;
        if (parse_header(r, line) < 0)
            return -1;
    }
    return 0;
}

void log_request(const struct request *r) {
    fprintf(stderr, "%s %s host=%s agent=%s len=%ld\n",
            r->method, r->path, r->host, r->agent, r->content_length);
}
