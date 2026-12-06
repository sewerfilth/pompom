#include "pompom/vault_bind.h"
#include "pompom/blake3.h"
#include <string.h>

pompom_host_t *pompom_host_create_from_vault(pompom_vault_t *vault,
                                             const char *code, const uint8_t token[32],
                                             uint8_t next_token[32], uint16_t port)
{
    if (!vault || !code || !token || !next_token) return NULL;
    uint8_t key[32];
    if (pompom_vault_score(vault, code, token, key, next_token) != POMPOM_VAULT_OK) {
        memset(key, 0, sizeof(key));
        return NULL;
    }
    pompom_host_t *h = pompom_host_create_key(key, sizeof(key), port);
    pompom_wipe(key, sizeof(key));
    return h;
}

pompom_chain_t *pompom_chain_create_from_vault(pompom_vault_t *vault,
                                               const char *code, const uint8_t token[32],
                                               uint8_t next_token[32],
                                               const char *path, int role,
                                               const uint8_t id[POMPOM_CHAIN_ID], unsigned beacons)
{
    if (!vault || !code || !token || !next_token) return NULL;
    uint8_t key[32];
    if (pompom_vault_score(vault, code, token, key, next_token) != POMPOM_VAULT_OK) {
        memset(key, 0, sizeof(key));
        return NULL;
    }
    pompom_chain_t *c = pompom_chain_create(path, role, key, id, beacons);
    pompom_wipe(key, sizeof(key));
    return c;
}
