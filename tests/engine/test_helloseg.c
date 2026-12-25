/* SNI in a later segment of a large ClientHello. */
#include <string.h>
#include "helloseg.h"
#include "check.h"

int main(void) {
    unsigned char hello[1400] = {0x16, 0x03, 0x01, 0x07, 0x00, 0x01};  /* record: 5 + 1792 */
    uint32_t a = 0x0100000A, b = 0x01010101;
    uint32_t a6[4] = {1, 2, 3, 4}, b6[4] = {5, 6, 7, 8};
    helloseg_flow_t f, g, f6;

    helloseg_flow(&f, 0, &a, &b, 1000, 443);
    helloseg_flow(&g, 0, &a, &b, 1001, 443);
    helloseg_flow(&f6, 1, a6, b6, 1000, 443);

    CHECK(!helloseg_is_later(&f, 2400, 1000));
    helloseg_first(&f, 1000, hello, 1400, 1000);
    CHECK(helloseg_is_later(&f, 2400, 1001));
    CHECK(helloseg_is_later(&f, 2400, 1002));        /* retransmission */
    CHECK(helloseg_is_later(&f, 2796, 1002));        /* last byte of the record */
    CHECK(!helloseg_is_later(&f, 2797, 1002));       /* data after the ClientHello */
    CHECK(!helloseg_is_later(&f, 1000, 1002));       /* the first segment again */
    CHECK(!helloseg_is_later(&g, 2400, 1002));       /* another connection */
    CHECK(!helloseg_is_later(&f6, 2400, 1002));
    CHECK(!helloseg_is_later(&f, 2400, 20000));      /* expired */

    /* the sequence number wraps */
    helloseg_first(&f6, 0xFFFFFF00u, hello, 1400, 30000);
    CHECK(helloseg_is_later(&f6, 0xFFFFFF00u + 1400, 30001));
    CHECK(!helloseg_is_later(&f6, 0xFFFFFF00u + 1797, 30001));

    /* complete in one segment, not a ClientHello, too short */
    hello[3] = 0x01;
    helloseg_first(&g, 1000, hello, 1400, 40000);
    CHECK(!helloseg_is_later(&g, 2400, 40001));
    hello[3] = 0x07; hello[5] = 0x02;
    helloseg_first(&g, 1000, hello, 1400, 40000);
    CHECK(!helloseg_is_later(&g, 2400, 40001));
    hello[5] = 0x01;
    helloseg_first(&g, 1000, hello, 5, 40000);
    CHECK(!helloseg_is_later(&g, 1005, 40001));

    /* a full table drops the oldest connection, not the newest */
    for (int i = 0; i < 200; i++) {
        helloseg_flow(&g, 0, &a, &b, (uint16_t)(2000 + i), 443);
        helloseg_first(&g, 1000, hello, 1400, 50000 + (uint64_t)i);
    }
    CHECK(helloseg_is_later(&g, 2400, 50200));
    helloseg_flow(&g, 0, &a, &b, 2000, 443);
    CHECK(!helloseg_is_later(&g, 2400, 50200));
    return DONE("helloseg");
}
