#include "pompom/cage.h"
#include <stdio.h>
#include <string.h>

static int fails = 0, total = 0;
#define CHECK(name, cond) do { \
    total++; \
    if (!(cond)) { printf("  [FAIL] %s\n", name); fails++; } \
    else printf("  [PASS] %s\n", name); \
} while (0)

int main(void) {
    const char *path = "pompom_cage_test.cage";
    remove(path);

    pompom_cage_t *c = pompom_cage_create(path, "test-group");
    CHECK("create ok", c != NULL);
    CHECK("name set", c && strcmp(pompom_cage_name(c), "test-group") == 0);
    CHECK("starts empty", c && pompom_cage_count(c) == 0);

    CHECK("create refuses an existing path", pompom_cage_create(path, "other") == NULL);

    CHECK("add ok", pompom_cage_add(c, "alice", "AAAA-BBBB-CCCC") == 0);
    CHECK("add second ok", pompom_cage_add(c, "bob", "DDDD-EEEE-FFFF") == 0);
    CHECK("count is 2", pompom_cage_count(c) == 2);
    CHECK("duplicate name rejected", pompom_cage_add(c, "alice", "0000-0000-0000") != 0);

    pompom_cage_member_t m;
    CHECK("find alice", pompom_cage_find(c, "alice", &m) == 0 && strcmp(m.code, "AAAA-BBBB-CCCC") == 0);
    CHECK("find missing fails", pompom_cage_find(c, "carol", &m) != 0);

    CHECK("get by index", pompom_cage_get(c, 1, &m) == 0 && strcmp(m.name, "bob") == 0);
    CHECK("get out of range fails", pompom_cage_get(c, 99, &m) != 0);

    CHECK("remove alice ok", pompom_cage_remove(c, "alice") == 0);
    CHECK("count is 1", pompom_cage_count(c) == 1);
    CHECK("alice gone", pompom_cage_find(c, "alice", &m) != 0);
    CHECK("bob still there", pompom_cage_find(c, "bob", &m) == 0);
    CHECK("remove missing fails", pompom_cage_remove(c, "alice") != 0);

    pompom_cage_close(c);

    /* reopen: persistence survives close */
    pompom_cage_t *c2 = pompom_cage_open(path);
    CHECK("reopen ok", c2 != NULL);
    CHECK("name survives reopen", c2 && strcmp(pompom_cage_name(c2), "test-group") == 0);
    CHECK("membership survives reopen", c2 && pompom_cage_count(c2) == 1);
    CHECK("bob survives reopen", c2 && pompom_cage_find(c2, "bob", &m) == 0 && strcmp(m.code, "DDDD-EEEE-FFFF") == 0);
    pompom_cage_close(c2);

    CHECK("open missing file fails", pompom_cage_open("no_such.cage") == NULL);

    remove(path);
    remove("pompom_cage_test.cage.tmp");

    printf("\n%d/%d checks passed\n", total - fails, total);
    return fails ? 1 : 0;
}
