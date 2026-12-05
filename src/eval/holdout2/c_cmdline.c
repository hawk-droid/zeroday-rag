#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Network diagnostics helper installed setuid root. */
int main(int argc, char **argv) {
    char cmd[256];
    if (argc != 2) {
        fprintf(stderr, "usage: %s <host>\n", argv[0]);
        return 1;
    }
    snprintf(cmd, sizeof cmd, "/bin/traceroute -m 10 %s", argv[1]);
    return system(cmd);
}
