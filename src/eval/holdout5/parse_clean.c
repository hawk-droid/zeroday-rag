/* Reads "key=value" lines from a config buffer into a fixed table. */
#include <stdio.h>
#include <string.h>

#define MAX_KEYS 32
#define KEY_LEN 32
#define VAL_LEN 128

struct entry { char key[KEY_LEN]; char val[VAL_LEN]; };
static struct entry table[MAX_KEYS];
static int count;

int add_line(const char *line)
{
    const char *eq = strchr(line, '=');
    size_t klen, vlen;

    if (!eq || count >= MAX_KEYS)
        return -1;
    klen = (size_t)(eq - line);
    vlen = strlen(eq + 1);
    if (klen == 0 || klen >= KEY_LEN || vlen >= VAL_LEN)
        return -1;
    memcpy(table[count].key, line, klen);
    table[count].key[klen] = '\0';
    memcpy(table[count].val, eq + 1, vlen + 1);
    count++;
    return 0;
}
