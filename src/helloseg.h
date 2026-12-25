#ifndef _HELLOSEG_H
#define _HELLOSEG_H
#include <stdint.h>

/*
 * Large TLS ClientHellos (Chrome's post-quantum key share) take two or more TCP
 * segments, and browsers shuffle the extensions, so the SNI may be in a later
 * segment, which does not look like a TLS record. This remembers the connections
 * whose ClientHello continues, to find those segments.
 *
 * Addresses are 4 words in network order (only the first one for IPv4), ports in
 * network order, sequence numbers in host order.
 */
typedef struct {
    int is_ipv6;
    uint32_t src[4], dst[4];
    uint16_t srcport, dstport;
} helloseg_flow_t;

void helloseg_flow(helloseg_flow_t *flow, int is_ipv6, const void *src, const void *dst,
                   uint16_t srcport, uint16_t dstport);

/* Call for a segment that starts with a TLS handshake record and has no SNI. */
void helloseg_first(const helloseg_flow_t *flow, uint32_t seq,
                    const unsigned char *data, unsigned int len, uint64_t now_ms);

/* Returns 1 when the segment at seq is a later part of a remembered ClientHello.
 * A retransmission matches again. */
int helloseg_is_later(const helloseg_flow_t *flow, uint32_t seq, uint64_t now_ms);

#endif
