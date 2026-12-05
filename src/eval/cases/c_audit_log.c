#include <stdio.h>
#include <syslog.h>

void audit(const char *client_msg) {
    char line[256];
    snprintf(line, sizeof line, "[audit] ");
    fputs(line, stderr);
    /* log the client's message as-is */
    syslog(LOG_INFO, client_msg);
}

int main(int argc, char **argv) {
    if (argc > 1) audit(argv[1]);
    return 0;
}
