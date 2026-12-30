// Queue boundaries without depending on writer scheduling. All requests
// are by value. The isolated inactive queue owns no thread or file.
#include "watch_journal.h"
#include "window_io.c"
#include <assert.h>
int main(void) {
    atomic_int fail = 0;
    ptm_window_writer q = {
        .failed = &fail, .lock = PTHREAD_MUTEX_INITIALIZER, .available = PTHREAD_COND_INITIALIZER};
    ptm_observation a = {.owner.attempt = 8};
    for (unsigned i = 1; i <= 128; i++) {
        a.owner.birth_us = i;
        assert(!ptm_window_offer(&q, &a, i) && q.used == i);
    }
    assert(ptm_window_offer(&q, &a, 129) != 0 && q.used == 128 && atomic_load(&fail));
    packet p;
    for (unsigned i = 1; i <= 128; i++) {
        assert(take(&q, &p) && p.number == i && p.row.owner.birth_us == i);
    }
    pthread_cond_destroy(&q.available);
    pthread_mutex_destroy(&q.lock);
    puts("E10 127,128 accepted, 129 held; 128 original rows and sequence preserved");
    ptm_journal *j = calloc(1, sizeof *j);
    assert(j);
    atomic_store(&fail, 0);
    j->failed = &fail;
    assert(!pthread_mutex_init(&j->lock, NULL) && !pthread_cond_init(&j->wait, NULL));
    for (int i = 1; i <= 256; i++)
        assert(!ptm_journal_add(j, "%d\n", i));
    assert(ptm_journal_add(j, "257\n") != 0 && atomic_load(&fail) && j->peak == 256 && j->in == 256 &&
           !strcmp(j->rows[0].data, "1\n") && !strcmp(j->rows[255].data, "256\n"));
    pthread_cond_destroy(&j->wait);
    pthread_mutex_destroy(&j->lock);
    free(j);
    puts("T10 bounded timing queue held at 256 without overwriting a receipt");
    return 0;
}
