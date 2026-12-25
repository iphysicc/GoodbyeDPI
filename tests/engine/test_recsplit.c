/* TLS record split: what the server receives, the numbers both sides see, and which hosts
 * it is used for. */
#include <string.h>
#include <stdlib.h>
#include "recsplit.h"
#include "check.h"

#define ISN 0xFFFFFFFEu                 /* wraps right after the SYN */
#define SRV 7000u                       /* the server's first data byte */
enum { S = RECSPLIT_SYN, A = RECSPLIT_ACK, F = RECSPLIT_FIN, R = RECSPLIT_RST };

static uint64_t now = 1000000;
static uint16_t port = 1000;
static helloseg_flow_t fl;
static unsigned char hello[1600];
static unsigned int hello_len = 517;

static void make_hello(unsigned int len) {
    hello_len = len;
    for (unsigned int i = 0; i < sizeof(hello); i++) hello[i] = (unsigned char)(i * 7);
    hello[0] = 0x16; hello[1] = 3; hello[2] = 1;
    hello[3] = (unsigned char)((len - 5) >> 8); hello[4] = (unsigned char)(len - 5);
    hello[5] = 1;
}
static void conn(uint32_t ip) {         /* a new connection */
    uint32_t a = 0x0100000A;
    helloseg_flow(&fl, 0, &a, &ip, port++, 443);
}
static int out(int flags, uint32_t *seq, uint32_t ack, const void *d, unsigned int n) {
    return recsplit_out(&fl, flags, seq, ack, d, n, now);
}
static int syn(uint32_t ip) {           /* 1: this connection will be split */
    uint32_t q = ISN;
    int r;
    conn(ip);
    r = out(S, &q, 0, NULL, 0);
    CHECK(r == RECSPLIT_CHANGED ? q == ISN - 5 : q == ISN);
    return r == RECSPLIT_CHANGED;
}
static int send_hello(void) {
    uint32_t q = ISN + 1;
    return out(A, &q, SRV, hello, hello_len);
}
static void normal(const char *host) { recsplit_hello(&fl, SRV, host, (unsigned)strlen(host), now); }
static int in(int flags, uint32_t seq) { uint32_t k = ISN + 1 + hello_len; return recsplit_in(&fl, flags, seq, &k, now); }
/* one connection the normal way that is reset at once */
static void reset_normal(uint32_t ip, const char *host) { CHECK(!syn(ip)); normal(host); in(R | A, SRV); now += 100; }

static void test_stream(void) {
    unsigned char got[1700], head[RECSPLIT_HEAD];
    uint32_t q, k, srv_base = ISN - 5 + 1;
    unsigned int n1, n2;

    recsplit_address("discord.com", 0, "\1\1\1\1", now);
    CHECK(syn(0x01010101));
    q = ISN; CHECK(out(S, &q, 0, NULL, 0) == RECSPLIT_CHANGED && q == ISN - 5);     /* SYN again */
    k = ISN - 4;                                          /* SYN-ACK: the client must see its own number */
    CHECK(recsplit_in(&fl, S | A, SRV - 1, &k, now) == RECSPLIT_CHANGED && k == ISN + 1);
    q = ISN + 1; CHECK(out(A, &q, SRV, NULL, 0) == RECSPLIT_CHANGED && q == srv_base);

    q = ISN + 1; CHECK(out(A, &q, SRV, hello, hello_len) == RECSPLIT_HELLO && q == srv_base);
    recsplit_head(hello, head);
    memset(got, 0, sizeof(got));                          /* what the server puts together */
    memcpy(got + (q - srv_base), head, sizeof(head));
    memcpy(got + (ISN + 1 + RECSPLIT_CUT - srv_base), hello + RECSPLIT_CUT, hello_len - RECSPLIT_CUT);
    CHECK(q + RECSPLIT_HEAD == ISN + 1 + RECSPLIT_CUT);   /* no gap, no overlap */
    n1 = (unsigned)got[3] << 8 | got[4];
    CHECK(got[0] == 0x16 && n1 == RECSPLIT_FIRST);
    n2 = (unsigned)got[5 + n1 + 3] << 8 | got[5 + n1 + 4];
    CHECK(got[5 + n1] == 0x16 && got[5 + n1 + 1] == 3 && n1 + n2 == hello_len - 5);
    CHECK(!memcmp(got + 5, hello + 5, n1) && !memcmp(got + 10 + n1, hello + 5 + n1, n2));

    /* afterwards nothing is touched */
    q = ISN + 1 + hello_len; CHECK(out(A, &q, SRV + 100, "x", 1) == RECSPLIT_NONE && q == ISN + 1 + hello_len);
    CHECK(out(A, &q, SRV + 100, NULL, 0) == RECSPLIT_NONE && q == ISN + 1 + hello_len);
    k = ISN + 1 + hello_len; CHECK(recsplit_in(&fl, F | A, SRV + 100, &k, now) == RECSPLIT_NONE && k == ISN + 1 + hello_len);
    /* the ClientHello again, and only its rest */
    q = ISN + 1; CHECK(out(A, &q, SRV, hello, hello_len) == RECSPLIT_HELLO && q == srv_base);
    q = ISN + 1 + RECSPLIT_CUT; CHECK(out(A, &q, SRV, hello + RECSPLIT_CUT, 100) == RECSPLIT_NONE);

    /* closed or refused before any data */
    CHECK(syn(0x01010101));
    q = ISN + 1; CHECK(out(F | A, &q, SRV, NULL, 0) == RECSPLIT_CHANGED && q == srv_base);
    k = ISN - 3; CHECK(recsplit_in(&fl, F | A, SRV, &k, now) == RECSPLIT_CHANGED && k == ISN + 2);
    CHECK(syn(0x01010101));
    k = ISN - 4; CHECK(recsplit_in(&fl, R | A, 0, &k, now) == RECSPLIT_CHANGED && k == ISN + 1);

    /* a large ClientHello whose first segment is full */
    make_hello(1600);
    CHECK(syn(0x01010101));
    q = ISN + 1; CHECK(out(A, &q, SRV, hello, 1400) == RECSPLIT_HELLO);
    recsplit_head(hello, head);
    CHECK((((unsigned)head[RECSPLIT_CUT + 3] << 8) | head[RECSPLIT_CUT + 4]) == 1595 - RECSPLIT_FIRST);
    make_hello(517);

    /* only the lost first packet again */
    CHECK(syn(0x01010101)); send_hello();
    q = ISN + 1; CHECK(out(A, &q, SRV, hello, RECSPLIT_CUT) == RECSPLIT_HELLO && q == srv_base);
    /* the server answers an earlier SYN that went out unchanged */
    CHECK(syn(0x01010101));
    k = ISN + 1; CHECK(recsplit_in(&fl, S | A, SRV - 1, &k, now) == RECSPLIT_NONE && k == ISN + 1);
    CHECK(send_hello() == RECSPLIT_NONE);

    /* SYN with data, other traffic, not a ClientHello */
    conn(0x01010101); q = ISN; CHECK(out(S, &q, 0, "x", 1) == RECSPLIT_NONE && q == ISN);
    CHECK(!syn(0x02020202));
    CHECK(send_hello() == RECSPLIT_NONE);
    recsplit_address("discord.gg", 0, "\5\5\5\5", now);
    CHECK(syn(0x05050505));
    q = ISN + 1; CHECK(out(A, &q, SRV, "GET / HTTP/1.1\r\n", 16) == RECSPLIT_ABORT);
    CHECK(!syn(0x05050505));                              /* and not tried again */
}

static void test_hosts(void) {
    uint32_t v6[4] = {1, 2, 3, 4}, me[4] = {9, 9, 9, 9}, q = ISN;

    recsplit_address("notdiscord.com", 0, "\6\6\6\6", now);
    recsplit_address("discord.com.evil.net", 0, "\6\6\6\6", now);
    CHECK(!syn(0x06060606));
    recsplit_address("cdn.discordapp.com", 1, v6, now);
    helloseg_flow(&fl, 1, me, v6, 5, 443);
    CHECK(out(S, &q, 0, NULL, 0) == RECSPLIT_CHANGED);

    /* without our DNS the address comes from the first connection */
    CHECK(!syn(0x07070707)); normal("www.wattpad.com");
    CHECK(syn(0x07070707));
}

static void test_learn(void) {
    /* one reset is not enough, nor are two far apart */
    reset_normal(0x11111111, "slow.example"); CHECK(!syn(0x11111111));
    now += 700000;
    reset_normal(0x11111111, "slow.example"); CHECK(!syn(0x11111111));

    reset_normal(0x12121212, "blocked.example");
    reset_normal(0x12121212, "blocked.example");
    CHECK(syn(0x12121212));                               /* learned */
    CHECK(send_hello() == RECSPLIT_HELLO);
    in(F | A, SRV + 500);                                 /* works: proven */
    recsplit_address("blocked.example", 0, "\x13\x13\x13\x13", now);
    CHECK(syn(0x13131313));                               /* its other addresses too */

    /* resets that are not the DPI's: after an answer, or much later */
    for (int i = 0; i < 4; i++) { CHECK(!syn(0x14141414)); normal("fine.example"); in(R | A, SRV + 100); }
    for (int i = 0; i < 4; i++) { CHECK(!syn(0x14141414)); normal("fine.example"); now += 6000; in(R | A, SRV); }
    CHECK(!syn(0x14141414));
}

/* splits n connections that all fail in the same way */
static void fail(uint32_t ip, int n, int how) {
    uint32_t q;
    for (int i = 0; i < n; i++) {
        CHECK(syn(ip));
        send_hello();
        if (how == 0) in(R | A, SRV);
        if (how == 1) in(F | A, SRV);
        if (how == 2) { send_hello(); send_hello(); }     /* no answer at all */
        if (how == 4) in(F | A, SRV + 7);                     /* a TLS alert */
        if (how == 5) { q = ISN + 1 + hello_len; out(R | A, &q, SRV + 7, NULL, 0); }
        if (how == 3) { now += 3500; q = ISN + 1 + hello_len; out(F | A, &q, SRV, NULL, 0); }
    }
}

static void test_back_off(void) {
    uint32_t q;
    char host[32];

    /* a learned host that does not accept the split: tried once */
    for (int how = 0; how < 6; how++) {
        uint32_t ip = 0x21212121u + (uint32_t)how;
        sprintf(host, "bank%d.example", how);
        reset_normal(ip, host); reset_normal(ip, host);
        fail(ip, 1, how);
        CHECK(!syn(ip));
        now += 3000000; CHECK(!syn(ip));
        reset_normal(ip, host); reset_normal(ip, host); reset_normal(ip, host);
        CHECK(!syn(ip));
        now += 700000;                                    /* may be learned again an hour later */
        reset_normal(ip, host); reset_normal(ip, host);
        CHECK(syn(ip));
    }
    /* the user closed the page: says nothing about the host */
    reset_normal(0x31313131, "quick.example"); reset_normal(0x31313131, "quick.example");
    CHECK(syn(0x31313131)); send_hello(); now += 200; q = ISN + 1 + hello_len; out(F | A, &q, SRV, NULL, 0);
    CHECK(syn(0x31313131));

    /* a built-in host needs four in a row; once proven it is back soon */
    recsplit_address("roblox.com", 0, "\x41\x41\x41\x41", now);
    fail(0x41414141, 3, 0);
    CHECK(syn(0x41414141)); send_hello(); in(F | A, SRV + 900);
    fail(0x41414141, 3, 0); CHECK(syn(0x41414141));
    fail(0x41414141, 1, 0); CHECK(!syn(0x41414141));
    now += 121000; CHECK(syn(0x41414141));
}

static int hello_again(uint32_t ip, const char *host, int times) {
    int plain = 0;
    CHECK(!syn(ip));
    while (times--) plain = recsplit_hello(&fl, SRV, host, (unsigned)strlen(host), now);
    now += 11000;
    return plain;
}

static void test_plain(void) {
    /* no answer twice: left alone from then on */
    for (int i = 0; i < 5; i++)
        CHECK(!hello_again(0x61616161, "stall.example", 2));    /* ordinary packet loss */
    CHECK(!hello_again(0x61616161, "stall.example", 3));
    CHECK(!hello_again(0x61616161, "stall.example", 1));
    CHECK(hello_again(0x61616161, "stall.example", 3));
    CHECK(hello_again(0x61616161, "stall.example", 1));
    CHECK(recsplit_hello(&fl, SRV, NULL, 0, now));        /* SNI in a later segment */
    CHECK(!syn(0x61616161));
    /* resets without tricks: it is blocked after all */
    reset_normal(0x61616161, "stall.example"); CHECK(!syn(0x61616161));
    reset_normal(0x61616161, "stall.example");
    CHECK(syn(0x61616161));

    /* stalls of one outage count once; stalls without tricks bring them back */
    now += 700000;
    for (int i = 0; i < 4; i++) { CHECK(!hello_again(0x64646464, "lossy.example", 3)); now -= 10900; }
    now += 11000;
    CHECK(hello_again(0x64646464, "lossy.example", 3));
    CHECK(!hello_again(0x64646464, "lossy.example", 3));
    /* an address shared with a blocked host stays the blocked host's */
    recsplit_address("wattpad.com", 0, "\x65\x65\x65\x65", now);
    recsplit_address("www.turkiye.gov.tr", 0, "\x65\x65\x65\x65", now);
    CHECK(syn(0x65656565));

    /* the list; and a blocked host is never left alone */
    CHECK(hello_again(0x62626262, "www.turkiye.gov.tr", 1));
    for (int i = 0; i < 4; i++)
        reset_normal(0x62626262, "www.turkiye.gov.tr");
    CHECK(!syn(0x62626262));
    for (int i = 0; i < 4; i++) {
        conn(0x63636363);
        CHECK(!recsplit_hello(&fl, SRV, "pastebin.com", 12, now));
        CHECK(!recsplit_hello(&fl, SRV, "pastebin.com", 12, now));
    }
    CHECK(!recsplit_hello(&fl, SRV, NULL, 0, now));
}

static void test_full_tables(void) {
    char host[32];
    for (uint32_t i = 0; i < 2000; i++) {
        uint32_t ip = 0x50000000u + i;
        now++;
        sprintf(host, "h%u.discord.com", (unsigned)i);
        recsplit_address(host, 0, &ip, now);
        CHECK(syn(ip));
        CHECK(send_hello() == RECSPLIT_HELLO);
    }
    CHECK(!syn(0x50000000u));                             /* the oldest was dropped */
}

int main(void) {
    make_hello(517);
    recsplit_address("discord.com", 0, "\1\1\1\1", now);
    CHECK(!syn(0x01010101));                              /* off until enabled */
    recsplit_enable(0);
    CHECK(!syn(0x01010101));
    test_stream();
    test_hosts();
    test_learn();
    test_back_off();
    test_plain();
    test_full_tables();
    return DONE("recsplit");
}
