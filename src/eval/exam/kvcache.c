/*
 * Small in-memory key/value cache used by the configuration daemon.
 * Clients send "SET key value", "GET key" and "DEL key" commands.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BUCKETS 64
#define MAX_KEY 64
#define MAX_VAL 1024

struct item {
    char *key;
    char *value;
    struct item *next;
};

static struct item *table[BUCKETS];

static unsigned hash(const char *s) {
    unsigned h = 5381;
    while (*s)
        h = h * 33 + (unsigned char)*s++;
    return h % BUCKETS;
}

static struct item *lookup(const char *key) {
    for (struct item *it = table[hash(key)]; it; it = it->next)
        if (strcmp(it->key, key) == 0)
            return it;
    return NULL;
}

static void free_item(struct item *it) {
    free(it->key);
    free(it->value);
    free(it);
}

int cache_set(const char *key, const char *value) {
    if (strlen(key) >= MAX_KEY || strlen(value) >= MAX_VAL)
        return -1;
    struct item *it = lookup(key);
    if (it) {
        char *copy = strdup(value);
        if (!copy)
            return -1;
        free(it->value);
        it->value = copy;
        return 0;
    }
    it = calloc(1, sizeof *it);
    if (!it)
        return -1;
    it->key = strdup(key);
    it->value = strdup(value);
    if (!it->key || !it->value) {
        free_item(it);
        return -1;
    }
    unsigned b = hash(key);
    it->next = table[b];
    table[b] = it;
    return 0;
}

const char *cache_get(const char *key) {
    struct item *it = lookup(key);
    return it ? it->value : NULL;
}

int cache_del(const char *key) {
    unsigned b = hash(key);
    struct item *prev = NULL;
    for (struct item *it = table[b]; it; prev = it, it = it->next) {
        if (strcmp(it->key, key) != 0)
            continue;
        if (prev)
            prev->next = it->next;
        else
            table[b] = it->next;
        free_item(it);
        return 0;
    }
    return -1;
}

int cache_rename(const char *old_key, const char *new_key) {
    struct item *it = lookup(old_key);
    if (!it || strlen(new_key) >= MAX_KEY)
        return -1;
    if (cache_set(new_key, it->value) < 0) {
        free_item(it);
        return -1;
    }
    return cache_del(old_key);
}

int handle_command(char *line, char *reply, size_t reply_len) {
    char *cmd = strtok(line, " \r\n");
    char *key = strtok(NULL, " \r\n");
    char *arg = strtok(NULL, "\r\n");
    if (!cmd || !key)
        return snprintf(reply, reply_len, "ERR syntax\n");
    if (strcmp(cmd, "SET") == 0 && arg)
        return snprintf(reply, reply_len, cache_set(key, arg) == 0 ? "OK\n" : "ERR\n");
    if (strcmp(cmd, "GET") == 0) {
        const char *v = cache_get(key);
        return snprintf(reply, reply_len, "%s\n", v ? v : "(nil)");
    }
    if (strcmp(cmd, "DEL") == 0)
        return snprintf(reply, reply_len, cache_del(key) == 0 ? "OK\n" : "ERR\n");
    if (strcmp(cmd, "RENAME") == 0 && arg)
        return snprintf(reply, reply_len, cache_rename(key, arg) == 0 ? "OK\n" : "ERR\n");
    return snprintf(reply, reply_len, "ERR unknown\n");
}
