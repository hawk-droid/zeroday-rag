#include <stdio.h>
#include <string.h>

struct config { char name[16]; char role[16]; };

/* Reads "key=value" lines from a user-provided profile file. */
void load_profile(FILE *f, struct config *cfg) {
    char line[512];
    while (fgets(line, sizeof line, f)) {
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';
        if (strcmp(line, "name") == 0)
            strcpy(cfg->name, eq + 1);
    }
}
