/* Small key/value record store used by the config daemon. Records arrive from the
 * management socket as: int32 key_len | key bytes | int32 value_len | value bytes. */
#include <stdint.h>
#include <string.h>
#include <stdio.h>

#define KEY_MAX   64
#define VALUE_MAX 256
#define SLOTS     128

struct record {
    char key[KEY_MAX];
    char value[VALUE_MAX];
    int  used;
};

static struct record table[SLOTS];

static int32_t read_i32(const uint8_t *p)
{
    return (int32_t)((uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]);
}

static struct record *find_slot(const char *key)
{
    for (int i = 0; i < SLOTS; i++)
        if (table[i].used && strcmp(table[i].key, key) == 0)
            return &table[i];
    for (int i = 0; i < SLOTS; i++)
        if (!table[i].used)
            return &table[i];
    return NULL;
}

int store_record(const uint8_t *msg, size_t msg_len)
{
    int32_t key_len, value_len;
    const uint8_t *p = msg;
    struct record *r;
    char key[KEY_MAX];

    if (msg_len < 8)
        return -1;
    key_len = read_i32(p);
    p += 4;
    if (key_len >= KEY_MAX || (size_t)key_len + 8 > msg_len)
        return -1;
    memcpy(key, p, key_len);
    key[key_len] = '\0';
    p += key_len;

    value_len = read_i32(p);
    p += 4;
    if (value_len >= VALUE_MAX)
        return -1;
    if ((size_t)(p - msg) + (size_t)value_len > msg_len)
        return -1;

    r = find_slot(key);
    if (r == NULL)
        return -1;
    strcpy(r->key, key);
    memcpy(r->value, p, value_len);
    r->value[value_len] = '\0';
    r->used = 1;
    return 0;
}

void dump_records(FILE *out)
{
    for (int i = 0; i < SLOTS; i++)
        if (table[i].used)
            fprintf(out, "%s=%s\n", table[i].key, table[i].value);
}
