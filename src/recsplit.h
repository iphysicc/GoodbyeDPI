#ifndef _RECSPLIT_H
#define _RECSPLIT_H
#include <stdint.h>
#include "helloseg.h"

/*
 * Sends the TLS ClientHello of chosen hosts as two TLS records. DPI that puts TCP
 * segments back together still reads only the first record, which holds no SNI.
 *
 * The second record header makes the stream 5 bytes longer. To not have to move the
 * sequence numbers of the whole connection, the room is made before the first byte:
 * the SYN leaves with a sequence number 5 lower. Everything after the first 9 bytes
 * of the ClientHello then has the same number on both sides and is never touched.
 *
 * Some servers don't accept a ClientHello in two records, so it is used only for the
 * hosts in the built-in list and for hosts whose connections were reset repeatedly.
 * A host that does not answer to it goes back to the normal way.
 *
 * The opposite case is kept here too: some servers stop answering because of the fake
 * packets and TCP fragments of the normal way. After such stalls a host is left alone
 * (no tricks at all) until its connections are reset.
 *
 * The decision to split is made at the SYN, by address: addresses come from DNS answers and
 * from earlier connections to the same host. Flows are always client -> server,
 * numbers in host order.
 */
#define RECSPLIT_FIRST 4                      /* bytes in the first record */
#define RECSPLIT_CUT   (5 + RECSPLIT_FIRST)   /* client bytes covered by the first packet */
#define RECSPLIT_HEAD  (10 + RECSPLIT_FIRST)  /* size of the first packet: record + next header */

enum { RECSPLIT_SYN = 1, RECSPLIT_ACK = 2, RECSPLIT_FIN = 4, RECSPLIT_RST = 8 };
enum {
    RECSPLIT_NONE,       /* nothing to do */
    RECSPLIT_CHANGED,    /* the sequence or acknowledgment number was changed */
    RECSPLIT_HELLO,      /* send recsplit_head() at *seq, then the data from RECSPLIT_CUT on */
    RECSPLIT_ABORT       /* not a ClientHello: reset the connection */
};

void recsplit_enable(int verbose);

int recsplit_out(const helloseg_flow_t *flow, int flags, uint32_t *seq, uint32_t ack,
                 const unsigned char *data, unsigned int len, uint64_t now_ms);
int recsplit_in(const helloseg_flow_t *flow, int flags, uint32_t seq, uint32_t *ack,
                uint64_t now_ms);
void recsplit_head(const unsigned char *data, unsigned char head[RECSPLIT_HEAD]);

/* Call for a ClientHello segment that recsplit_out() left alone, before any trick; host is
 * NULL when the segment has no SNI. Returns 1 when it has to go out as it is. */
int recsplit_hello(const helloseg_flow_t *flow, uint32_t ack, const char *host,
                   unsigned int len, uint64_t now_ms);

/* Host has this address (4 or 16 bytes). Thread safe. */
void recsplit_address(const char *host, int is_ipv6, const void *addr, uint64_t now_ms);

#endif
