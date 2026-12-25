/*
 * Finds the later TCP segments of a TLS ClientHello, see helloseg.h.
 * Used by the packet loop only, so there is no locking.
 */
#include <string.h>
#include "helloseg.h"

#define HELLOSEG_FLOWS  128
#define HELLOSEG_TTL_MS 10000

typedef struct {
    uint64_t seen;                /* 0: free */
    helloseg_flow_t flow;
    uint32_t next, end;           /* the rest of the record: [next, end) */
} helloseg_entry_t;

static helloseg_entry_t entries[HELLOSEG_FLOWS];

void helloseg_flow(helloseg_flow_t *flow, int is_ipv6, const void *src, const void *dst,
                   uint16_t srcport, uint16_t dstport)
{
    size_t len = is_ipv6 ? 16 : 4;

    memset(flow, 0, sizeof(*flow));   /* compared with memcmp: padding included */
    flow->is_ipv6 = is_ipv6;
    memcpy(flow->src, src, len);
    memcpy(flow->dst, dst, len);
    flow->srcport = srcport;
    flow->dstport = dstport;
}

void helloseg_first(const helloseg_flow_t *flow, uint32_t seq,
                    const unsigned char *data, unsigned int len, uint64_t now_ms)
{
    helloseg_entry_t *slot = &entries[0];
    uint32_t record;

    /* handshake record holding a ClientHello */
    if (len < 6 || data[0] != 0x16 || data[1] != 0x03 || data[5] != 0x01)
        return;
    record = 5 + (((uint32_t)data[3] << 8) | data[4]);
    if (record <= len)
        return;

    for (int i = 0; i < HELLOSEG_FLOWS; i++) {
        helloseg_entry_t *e = &entries[i];
        if (e->seen && memcmp(&e->flow, flow, sizeof(*flow)) == 0) {
            slot = e;
            break;
        }
        if (e->seen < slot->seen)     /* a free or the oldest entry */
            slot = e;
    }
    slot->seen = now_ms ? now_ms : 1;
    slot->flow = *flow;
    slot->next = seq + len;
    slot->end = seq + record;
}

int helloseg_is_later(const helloseg_flow_t *flow, uint32_t seq, uint64_t now_ms) {
    for (int i = 0; i < HELLOSEG_FLOWS; i++) {
        const helloseg_entry_t *e = &entries[i];
        if (e->seen && now_ms - e->seen <= HELLOSEG_TTL_MS &&
            memcmp(&e->flow, flow, sizeof(*flow)) == 0)
            return seq - e->next < e->end - e->next;   /* wraps with the sequence */
    }
    return 0;
}
