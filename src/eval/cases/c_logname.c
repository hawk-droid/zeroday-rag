#include <stdio.h>
#include <string.h>

struct session {
    char user[32];
    int  is_admin;
};

void set_user(struct session *s, const char *header_value) {
    /* header_value comes straight from the HTTP "X-User" header */
    strcpy(s->user, header_value);
}

int main(int argc, char **argv) {
    struct session s = {0};
    if (argc > 1) set_user(&s, argv[1]);
    printf("user=%s admin=%d\n", s.user, s.is_admin);
    return 0;
}
