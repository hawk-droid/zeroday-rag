#include <stdarg.h>
#include <stdio.h>

static FILE *logf;

static void log_line(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vfprintf(logf, fmt, ap);
    va_end(ap);
    fputc('\n', logf);
}

void on_login_failed(const char *username) {
    char msg[128];
    snprintf(msg, sizeof msg, "login failed for user %s", username);
    log_line(msg);
}
