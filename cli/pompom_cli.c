/*
 * pompom — a small CLI over vault.h and cage.h.
 *
 * Every secret (a lower key, a token, a scored value) moves through
 * this tool only as a hex string on stdin/stdout/argv — it is the
 * caller's job to keep that off a shell history or a log, same as any
 * other credential-bearing CLI. This tool does not add a storage
 * layer of its own for them.
 *
 * Usage:
 *   pompom vault create <path>
 *   pompom vault enrol  <path> <lower-hex64> <name>
 *   pompom vault score  <path> <lower-hex64> <code> <token-hex64>
 *   pompom vault derive <path> <lower-hex64> <parent-code> <parent-token-hex64> <child-name>
 *   pompom vault attempts <path> <lower-hex64> [max]
 *
 *   pompom cage create <path> <name>
 *   pompom cage add    <path> <member-name> <code>
 *   pompom cage remove <path> <member-name>
 *   pompom cage list   <path>
 */
#include "pompom/vault.h"
#include "pompom/cage.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <errno.h>

#if defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>
#elif defined(__APPLE__)
#include <stdlib.h>
#else
#include <sys/random.h>
#endif

static void randombytes(uint8_t *out, size_t len) {
#if defined(__APPLE__)
    arc4random_buf(out, len);
#elif defined(_WIN32)
    BCryptGenRandom(NULL, out, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
#else
    while (len) {
        ssize_t n = getrandom(out, len, 0);
        if (n < 0) { if (errno == EINTR) continue; abort(); }
        out += n; len -= (size_t)n;
    }
#endif
}

static int hex_to_bytes(const char *hex, uint8_t *out, size_t outlen) {
    if (strlen(hex) != outlen * 2) return -1;
    for (size_t i = 0; i < outlen; i++) {
        unsigned v;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

static void bytes_to_hex(const uint8_t *in, size_t len, char *out) {
    for (size_t i = 0; i < len; i++) sprintf(out + 2 * i, "%02x", in[i]);
    out[2 * len] = '\0';
}

static int cmd_vault_create(int argc, char **argv) {
    if (argc != 1) { fprintf(stderr, "usage: pompom vault create <path>\n"); return 1; }
    uint8_t lower[32];
    randombytes(lower, sizeof(lower));

    pompom_vault_t *v = pompom_vault_create(argv[0], lower);
    if (!v) { fprintf(stderr, "error: could not create vault at %s\n", argv[0]); return 1; }
    pompom_vault_close(v);

    char hex[65];
    bytes_to_hex(lower, 32, hex);
    printf("vault created: %s\n", argv[0]);
    printf("lower key (keep this secret, nothing else can recover it): %s\n", hex);
    return 0;
}

static int cmd_vault_enrol(int argc, char **argv) {
    if (argc != 3) { fprintf(stderr, "usage: pompom vault enrol <path> <lower-hex64> <name>\n"); return 1; }
    uint8_t lower[32];
    if (hex_to_bytes(argv[1], lower, 32) != 0) { fprintf(stderr, "error: bad lower key hex\n"); return 1; }

    pompom_vault_t *v = pompom_vault_open(argv[0], lower);
    if (!v) { fprintf(stderr, "error: could not open vault\n"); return 1; }

    char code[POMPOM_VAULT_CODE];
    uint8_t token[32];
    int rc = pompom_vault_enrol(v, argv[2], strlen(argv[2]), code, token);
    pompom_vault_close(v);
    if (rc != POMPOM_VAULT_OK) { fprintf(stderr, "error: enrol failed (name taken, or table full)\n"); return 1; }

    char hex[65];
    bytes_to_hex(token, 32, hex);
    printf("code:  %s\n", code);
    printf("token: %s\n", hex);
    return 0;
}

static int cmd_vault_score(int argc, char **argv) {
    if (argc != 4) { fprintf(stderr, "usage: pompom vault score <path> <lower-hex64> <code> <token-hex64>\n"); return 1; }
    uint8_t lower[32], token[32];
    if (hex_to_bytes(argv[1], lower, 32) != 0) { fprintf(stderr, "error: bad lower key hex\n"); return 1; }
    if (hex_to_bytes(argv[3], token, 32) != 0) { fprintf(stderr, "error: bad token hex\n"); return 1; }

    pompom_vault_t *v = pompom_vault_open(argv[0], lower);
    if (!v) { fprintf(stderr, "error: could not open vault\n"); return 1; }

    uint8_t value[32], next[32];
    int rc = pompom_vault_score(v, argv[2], token, value, next);
    pompom_vault_close(v);
    if (rc != POMPOM_VAULT_OK) { fprintf(stderr, "error: score failed (I/O)\n"); return 1; }

    char vhex[65], nhex[65];
    bytes_to_hex(value, 32, vhex);
    bytes_to_hex(next, 32, nhex);
    printf("value:      %s\n", vhex);
    printf("next token: %s\n", nhex);
    printf("note: this call always reports success, right or wrong token — see vault.h.\n");
    return 0;
}

static int cmd_vault_derive(int argc, char **argv) {
    if (argc != 5) {
        fprintf(stderr, "usage: pompom vault derive <path> <lower-hex64> <parent-code> <parent-token-hex64> <child-name>\n");
        return 1;
    }
    uint8_t lower[32], ptoken[32];
    if (hex_to_bytes(argv[1], lower, 32) != 0) { fprintf(stderr, "error: bad lower key hex\n"); return 1; }
    if (hex_to_bytes(argv[3], ptoken, 32) != 0) { fprintf(stderr, "error: bad parent token hex\n"); return 1; }

    pompom_vault_t *v = pompom_vault_open(argv[0], lower);
    if (!v) { fprintf(stderr, "error: could not open vault\n"); return 1; }

    char ccode[POMPOM_VAULT_CODE];
    uint8_t ctoken[32];
    int rc = pompom_vault_derive(v, argv[2], ptoken, argv[4], strlen(argv[4]), ccode, ctoken);
    pompom_vault_close(v);
    if (rc != POMPOM_VAULT_OK) { fprintf(stderr, "error: derive failed (bad parent code/token, or child name taken)\n"); return 1; }

    char hex[65];
    bytes_to_hex(ctoken, 32, hex);
    printf("child code:  %s\n", ccode);
    printf("child token: %s\n", hex);
    return 0;
}

static int cmd_vault_attempts(int argc, char **argv) {
    if (argc != 2 && argc != 3) { fprintf(stderr, "usage: pompom vault attempts <path> <lower-hex64> [max]\n"); return 1; }
    uint8_t lower[32];
    if (hex_to_bytes(argv[1], lower, 32) != 0) { fprintf(stderr, "error: bad lower key hex\n"); return 1; }
    size_t max = argc == 3 ? (size_t)atoi(argv[2]) : 20;

    pompom_vault_t *v = pompom_vault_open(argv[0], lower);
    if (!v) { fprintf(stderr, "error: could not open vault\n"); return 1; }

    pompom_vault_attempt_t *attempts = calloc(max, sizeof(*attempts));
    uint64_t n = pompom_vault_attempts(v, attempts, max);
    pompom_vault_close(v);

    for (uint64_t i = 0; i < n; i++) {
        time_t t = (time_t)attempts[i].time;
        char tbuf[32];
        strftime(tbuf, sizeof(tbuf), "%Y-%m-%d %H:%M:%S", localtime(&t));
        printf("#%llu  %s  code=%s  %s  caller_kind=%u\n",
               (unsigned long long)attempts[i].seq, tbuf, attempts[i].code,
               attempts[i].passed ? "PASS" : "FAIL", attempts[i].caller_kind);
    }
    free(attempts);
    return 0;
}

static int cmd_cage_create(int argc, char **argv) {
    if (argc != 2) { fprintf(stderr, "usage: pompom cage create <path> <name>\n"); return 1; }
    pompom_cage_t *c = pompom_cage_create(argv[0], argv[1]);
    if (!c) { fprintf(stderr, "error: could not create cage (path exists?)\n"); return 1; }
    pompom_cage_close(c);
    printf("cage created: %s (\"%s\")\n", argv[0], argv[1]);
    return 0;
}

static int cmd_cage_add(int argc, char **argv) {
    if (argc != 3) { fprintf(stderr, "usage: pompom cage add <path> <member-name> <code>\n"); return 1; }
    pompom_cage_t *c = pompom_cage_open(argv[0]);
    if (!c) { fprintf(stderr, "error: could not open cage\n"); return 1; }
    int rc = pompom_cage_add(c, argv[1], argv[2]);
    pompom_cage_close(c);
    if (rc != 0) { fprintf(stderr, "error: add failed (duplicate name, or table full)\n"); return 1; }
    printf("added %s -> %s\n", argv[1], argv[2]);
    return 0;
}

static int cmd_cage_remove(int argc, char **argv) {
    if (argc != 2) { fprintf(stderr, "usage: pompom cage remove <path> <member-name>\n"); return 1; }
    pompom_cage_t *c = pompom_cage_open(argv[0]);
    if (!c) { fprintf(stderr, "error: could not open cage\n"); return 1; }
    int rc = pompom_cage_remove(c, argv[1]);
    pompom_cage_close(c);
    if (rc != 0) { fprintf(stderr, "error: remove failed (no such member)\n"); return 1; }
    printf("removed %s\n", argv[1]);
    return 0;
}

static int cmd_cage_list(int argc, char **argv) {
    if (argc != 1) { fprintf(stderr, "usage: pompom cage list <path>\n"); return 1; }
    pompom_cage_t *c = pompom_cage_open(argv[0]);
    if (!c) { fprintf(stderr, "error: could not open cage\n"); return 1; }
    printf("cage: %s\n", pompom_cage_name(c));
    size_t n = pompom_cage_count(c);
    for (size_t i = 0; i < n; i++) {
        pompom_cage_member_t m;
        pompom_cage_get(c, i, &m);
        printf("  %-32s %s\n", m.name, m.code);
    }
    pompom_cage_close(c);
    return 0;
}

static void usage(void) {
    fprintf(stderr,
        "pompom — vault and cage CLI\n\n"
        "  pompom vault create <path>\n"
        "  pompom vault enrol  <path> <lower-hex64> <name>\n"
        "  pompom vault score  <path> <lower-hex64> <code> <token-hex64>\n"
        "  pompom vault derive <path> <lower-hex64> <parent-code> <parent-token-hex64> <child-name>\n"
        "  pompom vault attempts <path> <lower-hex64> [max]\n\n"
        "  pompom cage create <path> <name>\n"
        "  pompom cage add    <path> <member-name> <code>\n"
        "  pompom cage remove <path> <member-name>\n"
        "  pompom cage list   <path>\n");
}

int main(int argc, char **argv) {
    if (argc < 3) { usage(); return 1; }
    const char *group = argv[1], *verb = argv[2];
    int rest = argc - 3;
    char **args = argv + 3;

    if (strcmp(group, "vault") == 0) {
        if (strcmp(verb, "create") == 0) return cmd_vault_create(rest, args);
        if (strcmp(verb, "enrol") == 0) return cmd_vault_enrol(rest, args);
        if (strcmp(verb, "score") == 0) return cmd_vault_score(rest, args);
        if (strcmp(verb, "derive") == 0) return cmd_vault_derive(rest, args);
        if (strcmp(verb, "attempts") == 0) return cmd_vault_attempts(rest, args);
    } else if (strcmp(group, "cage") == 0) {
        if (strcmp(verb, "create") == 0) return cmd_cage_create(rest, args);
        if (strcmp(verb, "add") == 0) return cmd_cage_add(rest, args);
        if (strcmp(verb, "remove") == 0) return cmd_cage_remove(rest, args);
        if (strcmp(verb, "list") == 0) return cmd_cage_list(rest, args);
    }

    usage();
    return 1;
}
