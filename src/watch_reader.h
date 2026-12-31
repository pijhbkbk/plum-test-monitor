#ifndef PTM_WATCH_READER_H
#define PTM_WATCH_READER_H

#include <stdbool.h>
#include <stdint.h>
#include <stdatomic.h>

/* A flow belongs to the watch process, not to a reusable fd. The owner
 * stops reading before handing off its generation by value. Only the
 * successful claimant may close, wait, release memory, or publish a seal. */
typedef struct {
    atomic_ullong phase, acknowledged;
} ptm_reader_flow;

typedef enum {
    PTM_READER_OPEN = 1, PTM_READER_CLOSING, PTM_READER_COMMITTED, PTM_READER_FAILED
} ptm_reader_phase;

static inline unsigned long long ptm_reader_tag(unsigned generation, unsigned value) {
    return ((unsigned long long)generation << 32) | value;
}

static inline unsigned ptm_reader_begin(ptm_reader_flow *flow) {
    unsigned long long previous = atomic_load(&flow->phase);
    unsigned generation = (unsigned)(previous >> 32) + 1;
    if (!generation || (previous && (unsigned)previous != PTM_READER_COMMITTED &&
                         (unsigned)previous != PTM_READER_FAILED))
        return 0;
    if (!atomic_compare_exchange_strong(&flow->phase, &previous,
                                         ptm_reader_tag(generation, PTM_READER_OPEN)))
        return 0;
    /* No datagram can be sent until begin returns. Late acknowledgements
     * from the former generation cannot match the new sequence number. */
    atomic_store(&flow->acknowledged, ptm_reader_tag(generation, 0));
    return generation;
}

/* Reject a late datagram before it can be interpreted as a signal. An
 * acknowledged ordinal alone is insufficient once the source has retired. */
static inline bool ptm_reader_next(const ptm_reader_flow *flow, unsigned generation, unsigned ordinal) {
    if (!generation || !ordinal)
        return false;
    unsigned long long state = atomic_load(&flow->phase);
    if (state != ptm_reader_tag(generation, PTM_READER_OPEN) &&
        state != ptm_reader_tag(generation, PTM_READER_CLOSING))
        return false;
    return atomic_load(&flow->acknowledged) == ptm_reader_tag(generation, ordinal - 1);
}

static inline bool ptm_reader_ack(ptm_reader_flow *flow, unsigned generation, unsigned ordinal) {
    if (!generation || !ordinal)
        return false;
    unsigned long long phase = atomic_load(&flow->phase);
    if (phase != ptm_reader_tag(generation, PTM_READER_OPEN) &&
        phase != ptm_reader_tag(generation, PTM_READER_CLOSING))
        return false;
    unsigned long long prior = ptm_reader_tag(generation, ordinal - 1);
    return atomic_compare_exchange_strong(&flow->acknowledged, &prior,
                                          ptm_reader_tag(generation, ordinal));
}

static inline bool ptm_reader_claim(ptm_reader_flow *flow, unsigned generation) {
    unsigned long long open = ptm_reader_tag(generation, PTM_READER_OPEN);
    return generation && atomic_compare_exchange_strong(&flow->phase, &open,
                                                         ptm_reader_tag(generation, PTM_READER_CLOSING));
}

static inline bool ptm_reader_finish(ptm_reader_flow *flow, unsigned generation, bool durable) {
    unsigned long long closing = ptm_reader_tag(generation, PTM_READER_CLOSING);
    unsigned outcome = durable ? PTM_READER_COMMITTED : PTM_READER_FAILED;
    return generation && atomic_compare_exchange_strong(&flow->phase, &closing,
                                                         ptm_reader_tag(generation, outcome));
}

static inline bool ptm_reader_committed(const ptm_reader_flow *flow, unsigned generation) {
    return generation && atomic_load(&flow->phase) == ptm_reader_tag(generation, PTM_READER_COMMITTED);
}

/* The writer supplies the terminal status only after all metadata has
 * actually reached the consumer. A count from another object is unusable. */
static inline bool ptm_reader_balanced(const ptm_reader_flow *flow, unsigned generation,
                                       unsigned rows, unsigned ignored, unsigned accepted,
                                       unsigned sent) {
    return generation && ignored <= rows && rows - ignored == accepted && accepted == sent &&
           atomic_load(&flow->acknowledged) == ptm_reader_tag(generation, sent);
}
#endif
