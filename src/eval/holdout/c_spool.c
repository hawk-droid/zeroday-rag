#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* setuid-root print spooler helper: appends a job line to the user's spool file */
int main(int argc, char **argv) {
    if (argc < 3) return 1;
    const char *path = argv[1];
    if (access(path, W_OK) != 0) {
        fprintf(stderr, "permission denied\n");
        return 1;
    }
    int fd = open(path, O_WRONLY | O_APPEND);
    if (fd < 0) return 1;
    write(fd, argv[2], strlen(argv[2]));
    close(fd);
    return 0;
}
