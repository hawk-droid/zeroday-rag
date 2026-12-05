#include <stdio.h>
#include <string.h>

void print_banner(const char *user) {
    char line[80];
    snprintf(line, sizeof line, "Welcome, %.40s!", user);
    printf("%s\n", line);
}

int main(int argc, char **argv) {
    print_banner(argc > 1 ? argv[1] : "guest");
    return 0;
}
