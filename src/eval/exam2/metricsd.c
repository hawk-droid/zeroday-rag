/*
 * metricsd - lightweight metrics collector.
 *
 * Listens on a UDP port for plain-text metric lines of the form
 *     <channel>|<name>|<value>|<type>\n
 * aggregates them per channel and periodically writes a summary file.
 * Configuration is read from /etc/metricsd.conf at start-up.
 */
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define MAX_CHANNELS   16
#define MAX_METRICS    64
#define NAME_LEN       48
#define LINE_LEN       512
#define CONF_PATH      "/etc/metricsd.conf"

enum metric_type { M_COUNTER, M_GAUGE, M_TIMER };

struct metric {
    char name[NAME_LEN];
    enum metric_type type;
    double value;
    double min, max, sum;
    uint64_t samples;
};

struct channel {
    char label[NAME_LEN];
    int enabled;
    size_t count;
    struct metric metrics[MAX_METRICS];
};

struct config {
    uint16_t port;
    int flush_interval;
    char summary_path[256];
    int verbose;
};

static struct channel channels[MAX_CHANNELS];
static struct config cfg = { 8125, 10, "/var/lib/metricsd/summary.txt", 0 };
static volatile sig_atomic_t stop_requested;
static uint64_t lines_received, lines_rejected;

static void on_signal(int sig) {
    (void)sig;
    stop_requested = 1;
}

static char *trim(char *s) {
    while (isspace((unsigned char)*s))
        s++;
    char *end = s + strlen(s);
    while (end > s && isspace((unsigned char)end[-1]))
        *--end = '\0';
    return s;
}

static int parse_bool(const char *v) {
    return strcmp(v, "yes") == 0 || strcmp(v, "true") == 0 || strcmp(v, "1") == 0;
}

static int load_config(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f)
        return errno == ENOENT ? 0 : -1;
    char line[LINE_LEN];
    int lineno = 0;
    while (fgets(line, sizeof line, f)) {
        lineno++;
        char *p = trim(line);
        if (*p == '#' || *p == '\0')
            continue;
        char *eq = strchr(p, '=');
        if (!eq) {
            fprintf(stderr, "%s:%d: missing '='\n", path, lineno);
            continue;
        }
        *eq = '\0';
        char *key = trim(p), *val = trim(eq + 1);
        if (strcmp(key, "port") == 0) {
            long port = strtol(val, NULL, 10);
            if (port > 0 && port < 65536)
                cfg.port = (uint16_t)port;
        } else if (strcmp(key, "flush_interval") == 0) {
            int n = atoi(val);
            cfg.flush_interval = n > 0 ? n : 10;
        } else if (strcmp(key, "summary_path") == 0) {
            snprintf(cfg.summary_path, sizeof cfg.summary_path, "%s", val);
        } else if (strcmp(key, "verbose") == 0) {
            cfg.verbose = parse_bool(val);
        } else if (strncmp(key, "channel.", 8) == 0) {
            int idx = atoi(key + 8);
            if (idx >= 0 && idx < MAX_CHANNELS) {
                snprintf(channels[idx].label, NAME_LEN, "%s", val);
                channels[idx].enabled = 1;
            }
        }
    }
    fclose(f);
    return 0;
}

static struct metric *find_metric(struct channel *ch, const char *name, enum metric_type type) {
    for (size_t i = 0; i < ch->count; i++)
        if (strcmp(ch->metrics[i].name, name) == 0)
            return &ch->metrics[i];
    if (ch->count == MAX_METRICS)
        return NULL;
    struct metric *m = &ch->metrics[ch->count++];
    memset(m, 0, sizeof *m);
    snprintf(m->name, NAME_LEN, "%s", name);
    m->type = type;
    return m;
}

static int parse_type(const char *s, enum metric_type *out) {
    if (strcmp(s, "c") == 0) { *out = M_COUNTER; return 0; }
    if (strcmp(s, "g") == 0) { *out = M_GAUGE; return 0; }
    if (strcmp(s, "ms") == 0) { *out = M_TIMER; return 0; }
    return -1;
}

static int valid_name(const char *s) {
    size_t n = strlen(s);
    if (n == 0 || n >= NAME_LEN)
        return 0;
    for (size_t i = 0; i < n; i++)
        if (!isalnum((unsigned char)s[i]) && s[i] != '.' && s[i] != '_' && s[i] != '-')
            return 0;
    return 1;
}

static void update_metric(struct metric *m, double v) {
    switch (m->type) {
    case M_COUNTER:
        m->value += v;
        break;
    case M_GAUGE:
        m->value = v;
        break;
    case M_TIMER:
        if (m->samples == 0 || v < m->min) m->min = v;
        if (m->samples == 0 || v > m->max) m->max = v;
        m->sum += v;
        m->value = m->sum / (double)(m->samples + 1);
        break;
    }
    m->samples++;
}

/* Handles one line "<channel>|<name>|<value>|<type>". Returns 0 if accepted. */
static int handle_line(char *line) {
    char *fields[4];
    int n = 0;
    char *save = NULL;
    for (char *tok = strtok_r(line, "|", &save); tok && n < 4; tok = strtok_r(NULL, "|", &save))
        fields[n++] = trim(tok);
    if (n != 4)
        return -1;

    int ch_idx = atoi(fields[0]);
    if (ch_idx >= MAX_CHANNELS)
        return -1;
    struct channel *ch = &channels[ch_idx];
    if (!ch->enabled)
        return -1;

    if (!valid_name(fields[1]))
        return -1;
    char *end;
    double v = strtod(fields[2], &end);
    if (end == fields[2] || *end != '\0')
        return -1;
    enum metric_type type;
    if (parse_type(fields[3], &type) < 0)
        return -1;

    struct metric *m = find_metric(ch, fields[1], type);
    if (!m || m->type != type)
        return -1;
    update_metric(m, v);
    return 0;
}

static void handle_datagram(char *buf, size_t len) {
    buf[len] = '\0';
    char *save = NULL;
    for (char *line = strtok_r(buf, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        lines_received++;
        if (strlen(line) >= LINE_LEN || handle_line(line) < 0)
            lines_rejected++;
    }
}

static const char *type_name(enum metric_type t) {
    switch (t) {
    case M_COUNTER: return "counter";
    case M_GAUGE:   return "gauge";
    case M_TIMER:   return "timer";
    }
    return "?";
}

static int write_summary(void) {
    char tmp[300];
    snprintf(tmp, sizeof tmp, "%s.tmp", cfg.summary_path);
    FILE *f = fopen(tmp, "w");
    if (!f)
        return -1;
    time_t now = time(NULL);
    fprintf(f, "# metricsd summary %ld\n", (long)now);
    fprintf(f, "# lines received=%llu rejected=%llu\n",
            (unsigned long long)lines_received, (unsigned long long)lines_rejected);
    for (int c = 0; c < MAX_CHANNELS; c++) {
        struct channel *ch = &channels[c];
        if (!ch->enabled)
            continue;
        fprintf(f, "[%s]\n", ch->label);
        for (size_t i = 0; i < ch->count; i++) {
            struct metric *m = &ch->metrics[i];
            if (m->type == M_TIMER)
                fprintf(f, "%s %s avg=%.3f min=%.3f max=%.3f n=%llu\n", m->name, type_name(m->type),
                        m->value, m->min, m->max, (unsigned long long)m->samples);
            else
                fprintf(f, "%s %s %.3f\n", m->name, type_name(m->type), m->value);
        }
    }
    if (fclose(f) != 0)
        return -1;
    return rename(tmp, cfg.summary_path);
}

static void reset_counters(void) {
    for (int c = 0; c < MAX_CHANNELS; c++)
        for (size_t i = 0; i < channels[c].count; i++)
            if (channels[c].metrics[i].type == M_COUNTER)
                channels[c].metrics[i].value = 0;
}

static int open_socket(uint16_t port) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0)
        return -1;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(port);
    if (bind(s, (struct sockaddr *)&addr, sizeof addr) < 0) {
        close(s);
        return -1;
    }
    struct timeval tv = { 1, 0 };
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    return s;
}

static void usage(const char *prog) {
    fprintf(stderr, "usage: %s [-c config] [-v]\n", prog);
}

int main(int argc, char **argv) {
    const char *conf = CONF_PATH;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-c") == 0 && i + 1 < argc) {
            conf = argv[++i];
        } else if (strcmp(argv[i], "-v") == 0) {
            cfg.verbose = 1;
        } else {
            usage(argv[0]);
            return 2;
        }
    }
    if (load_config(conf) < 0) {
        perror(conf);
        return 1;
    }
    if (!channels[0].enabled) {
        snprintf(channels[0].label, NAME_LEN, "default");
        channels[0].enabled = 1;
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    int s = open_socket(cfg.port);
    if (s < 0) {
        perror("socket");
        return 1;
    }
    if (cfg.verbose)
        fprintf(stderr, "metricsd listening on udp/%u\n", cfg.port);

    char buf[4096];
    time_t last_flush = time(NULL);
    while (!stop_requested) {
        ssize_t n = recv(s, buf, sizeof buf - 1, 0);
        if (n > 0)
            handle_datagram(buf, (size_t)n);
        else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
            break;
        time_t now = time(NULL);
        if (now - last_flush >= cfg.flush_interval) {
            if (write_summary() < 0 && cfg.verbose)
                perror("write_summary");
            reset_counters();
            last_flush = now;
        }
    }
    write_summary();
    close(s);
    return 0;
}
