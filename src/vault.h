#ifndef PTM_VAULT_H
#define PTM_VAULT_H

#include <sqlite3.h>

enum {
    PTM_VAULT_ERROR = -1,
    PTM_VAULT_SYNCED = 0,
    PTM_VAULT_EMERGENCY = 1,
    PTM_VAULT_WRONG_VOLUME = 2
};

/* All inputs borrowed for this call. Use an independent archival process and
   a read-only ledger connection. Both directories must be private, canonical
   and absolute. A missing primary disables this optional component.
   Positive results mean every event is durable but primary is incomplete.
   Negative results require investigation. No event or old spool is removed. */
int ptm_vault_sync(const char *primary, const char *emergency, const char *identity, sqlite3 *db);

#endif
