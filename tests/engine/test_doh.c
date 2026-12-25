/* DoH resolver with fake servers and a fake WinDivert: state handling, failover,
 * cache keys and packet building. Timings are a tenth of the real ones. */
#define DOH_START_MS        250
#define DOH_NET_PROBE_MS    300
#define DOH_FAIL_PROBE_MS   150
#define DOH_PASS_MS         250
#define DOH_GRACE_MS        25
#define DOH_RETRY_MS        30
#define DOH_OFFLINE_FAST_MS 300
#define DOH_OFFLINE_SLOW_MS 3000
#define DOH_DEMAND_MS       400
#define DOH_QUERY_WAIT_MS   300
#define DOH_TOTAL_MS        800
#define DOH_BAD_MS          1000
#define DOH_EXCHANGE fake_exchange
#define DOH_FLUSH    fake_flush
#define WINDIVERTEXPORT extern
static void fake_flush(void);
static int fake_exchange(void *c, int i, const char *q, unsigned long qlen, char *a, unsigned long cap, unsigned long *alen);
#include "../../src/doh.c"
#include "check.h"

#define DEAD 150                     /* a connect timeout */
#define N 4

enum { OK, BLACKHOLE, REFUSE, HTTP_ERROR, SERVFAIL, WRONG_QUESTION };
static volatile LONG mode[N], calls[N], flushes;
static char sent[70000];
static UINT sent_len;

void flush_dns_cache(void) {}
static void fake_flush(void) { InterlockedIncrement(&flushes); }

HANDLE WinDivertOpen(const char *f, WINDIVERT_LAYER l, INT16 p, UINT64 fl) { (void)f; (void)l; (void)p; (void)fl; return INVALID_HANDLE_VALUE; }
BOOL WinDivertRecv(HANDLE h, VOID *p, UINT n, UINT *r, WINDIVERT_ADDRESS *a) { (void)h; (void)p; (void)n; (void)r; (void)a; return FALSE; }
BOOL WinDivertSend(HANDLE h, const VOID *p, UINT n, UINT *s, const WINDIVERT_ADDRESS *a) {
    (void)h; (void)s; (void)a;
    memcpy(sent, p, n); sent_len = n;
    return TRUE;
}
BOOL WinDivertClose(HANDLE h) { (void)h; return TRUE; }
BOOL WinDivertSetParam(HANDLE h, WINDIVERT_PARAM p, UINT64 v) { (void)h; (void)p; (void)v; return TRUE; }
BOOL WinDivertHelperCalcChecksums(VOID *p, UINT n, WINDIVERT_ADDRESS *a, UINT64 f) { (void)p; (void)n; (void)a; (void)f; return TRUE; }
BOOL WinDivertHelperParsePacket(const VOID *p, UINT n, PWINDIVERT_IPHDR *a, PWINDIVERT_IPV6HDR *b, UINT8 *c,
    PWINDIVERT_ICMPHDR *d, PWINDIVERT_ICMPV6HDR *e, PWINDIVERT_TCPHDR *f, PWINDIVERT_UDPHDR *g, PVOID *h,
    UINT *i, PVOID *j, UINT *k) {
    (void)p; (void)n; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; (void)i; (void)j; (void)k;
    return FALSE;
}

static int fake_exchange(void *c, int i, const char *q, unsigned long qlen, char *a, unsigned long cap, unsigned long *alen) {
    LONG m = mode[i];
    UINT pos = 12;
    (void)c; (void)cap;
    InterlockedIncrement(&calls[i]);
    if (m == BLACKHOLE) { Sleep(DEAD); return 0; }
    if (m == REFUSE) return 0;
    if (m == HTTP_ERROR) return -1;
    Sleep(5);
    dns_skip_name((const unsigned char *)q, qlen, &pos);
    pos += 4;
    memcpy(a, q, pos);
    a[2] |= (char)0x80;
    memset(a + 6, 0, 6);
    if (m == SERVFAIL) { a[3] = 2; *alen = pos; return 1; }
    if (m == WRONG_QUESTION) a[13] ^= 1;
    a[7] = 1;                        /* one A record, its address tells the server */
    memcpy(a + pos, "\xC0\x0C\0\1\0\1\0\0\0\x3C\0\4\x0A\0\0", 15);
    a[pos + 15] = (char)(i + 1);
    *alen = pos + 16;
    return 1;
}

static void all(LONG m) { for (int i = 0; i < N; i++) mode[i] = m; }
static int total(void) { int n = 0; for (int i = 0; i < N; i++) n += calls[i]; return n; }

static int get_state(void) {
    int s;
    AcquireSRWLockShared(&state_lock); s = state; ReleaseSRWLockShared(&state_lock);
    return s;
}
static int wait_state(int want, DWORD ms) {
    ULONGLONG t0 = GetTickCount64();
    while (get_state() != want) {
        if (GetTickCount64() - t0 > ms) return 0;
        Sleep(5);
    }
    return 1;
}
/* All servers fine, a fresh probe done, no server marked as failed. */
static void reset(void) {
    all(OK);
    Sleep(DEAD + 50);
    doh_network_changed();
    wait_state(DOH_ONLINE, 2000);
    Sleep(50);
    for (int i = 0; i < N; i++) calls[i] = 0;
}

static ULONGLONG took;
/* Returns the number of the server that answered, 0 for plain DNS. */
static int ask(const char *name) {
    unsigned char q[300];
    static char a[DOH_MAX_ANSWER];
    DWORD n = build_query(name, q, sizeof(q)), alen = 0;
    ULONGLONG t0 = GetTickCount64();
    int r;
    q[0] = 0x12; q[1] = 0x34;
    r = resolve_query((char *)q, n, name, a, sizeof(a), &alen);
    took = GetTickCount64() - t0;
    if (!r) return 0;
    CHECK(a[0] == 0x12 && a[1] == 0x34);
    return (a[3] & 0x0F) ? -(a[3] & 0x0F) : a[alen - 1];
}

static DWORD add_opt(unsigned char *q, DWORD n, int size, int dnssec) {
    unsigned char o[11] = {0, 0, 41, (unsigned char)(size >> 8), (unsigned char)size, 0, 0, dnssec ? 0x80 : 0, 0, 0, 0};
    memcpy(q + n, o, 11);
    q[11] = 1;
    return n + 11;
}

static void start_probe(void) {
    probe_event = CreateEvent(NULL, FALSE, FALSE, NULL);
    probe_deadline = GetTickCount64() + DOH_START_MS;
    CloseHandle(CreateThread(NULL, 0, doh_probe_thread, NULL, 0, NULL));
}

static void test_state(void) {
    /* nothing reachable when the service starts */
    all(REFUSE);
    start_probe();
    CHECK(wait_state(DOH_OFFLINE, 600));
    CHECK(ask("boot1.test") == 0 && took < 60);
    CHECK(flushes == 0);
    all(OK);                         /* the network is up */
    CHECK(wait_state(DOH_ONLINE, 600));
    Sleep(30);
    CHECK(flushes == 1);             /* plain answers were given meanwhile */
    CHECK(ask("boot1.test") == 1);

    /* a query during the probe of a new network waits for it */
    reset();
    all(REFUSE);
    doh_network_changed();
    Sleep(50);
    all(OK);
    CHECK(ask("newnet.test") == 1);

    /* all servers blackholed: one slow query, then plain DNS at once */
    reset();
    all(BLACKHOLE);
    CHECK(ask("hole1.test") == 0);
    CHECK(took < 500);
    CHECK(get_state() == DOH_OFFLINE);
    CHECK(ask("hole2.test") == 0 && took < 60);
    CHECK(ask("hole3.test") == 0 && took < 60);
    all(OK);
    CHECK(wait_state(DOH_ONLINE, 900));
    CHECK(ask("hole1.test") == 1);

    /* long offline: a query brings the probe forward */
    reset();
    all(REFUSE);
    doh_network_changed();
    CHECK(wait_state(DOH_OFFLINE, 800));
    AcquireSRWLockExclusive(&state_lock);
    offline_passes = DOH_OFFLINE_FAST_N;
    ReleaseSRWLockExclusive(&state_lock);
    Sleep(DOH_OFFLINE_FAST_MS + DOH_DEMAND_MS + 100);
    all(OK);
    CHECK(ask("portal1.test") == 0 && took < 60);
    CHECK(wait_state(DOH_ONLINE, 300));
}

static void test_failover(void) {
    /* one dead server: a single delay, then avoided */
    reset();
    mode[0] = BLACKHOLE;
    CHECK(ask("one1.test") == 2);
    CHECK(took < 500);
    calls[0] = 0;
    CHECK(ask("one2.test") == 2 && took < 60);
    CHECK(ask("one3.test") == 2 && took < 60);
    CHECK(calls[0] == 0);
    CHECK(get_state() == DOH_ONLINE);

    /* only the last server works */
    reset();
    mode[0] = mode[1] = mode[2] = BLACKHOLE;
    CHECK(ask("last1.test") == 4);
    CHECK(took < 600);

    /* one failed exchange does not take DoH down */
    reset();
    server_failed(0, conn_gen);
    CHECK(ask("blip1.test") > 0);
    CHECK(get_state() == DOH_ONLINE);
    server_failed(1, conn_gen - 1);  /* news from an older session */
    CHECK(get_state() == DOH_ONLINE);

    /* wrong answers go to the next server without a new probe */
    reset();
    mode[0] = SERVFAIL;
    CHECK(ask("servfail1.test") == 2);
    CHECK(total() == 2 && get_state() == DOH_ONLINE);
    all(SERVFAIL);
    CHECK(ask("servfail2.test") == -2);   /* all agree: hand it to the client */
    CHECK(get_state() == DOH_ONLINE);
    reset();
    mode[0] = HTTP_ERROR;
    mode[1] = WRONG_QUESTION;
    CHECK(ask("wrong1.test") == 3);
}

static void test_cache(void) {
    unsigned char a[400], b[400];
    char ans[DOH_MAX_ANSWER];
    doh_key_t ka, kb;
    doh_edns_t e;
    DWORD n = build_query("Cache.Test", a, sizeof(a)), m, alen;

    reset();
    CHECK(ask("cached.test") == 1);
    CHECK(ask("cached.test") == 1 && total() == 1);

    memcpy(b, a, sizeof(a));
    b[13] ^= 0x20;                   /* other letter case: same question */
    CHECK(make_key(a, n, &ka) && make_key(b, n, &kb));
    CHECK(ka.len == kb.len && !memcmp(ka.b, kb.b, ka.len));

    m = add_opt(b, n, 1232, 0);      /* with EDNS */
    CHECK(make_key(b, m, &kb) && memcmp(ka.b, kb.b, ka.len) != 0);
    ka = kb;
    b[n + 7] = 0x80;                 /* and DNSSEC */
    CHECK(make_key(b, m, &kb) && memcmp(ka.b, kb.b, ka.len) != 0);
    CHECK(query_edns(b, m, &e) && e.present && e.dnssec_ok && e.udp_size == 1232);
    CHECK(query_edns(a, n, &e) && !e.present && e.udp_size == 512);

    memcpy(b + m, "\0\x0A\0\0", 4);  /* a cookie option: not shared */
    b[n + 10] = 4;
    CHECK(!make_key(b, m + 4, &kb));
    b[11] = 2;                       /* more than an OPT */
    CHECK(!make_key(b, m, &kb));
    CHECK(!make_key(b, n + 5, &kb)); /* cut off */

    /* the header says 1, nothing follows */
    memcpy(b, a, sizeof(a)); b[11] = 1;
    CHECK(!query_edns(b, n, &e));

    /* a plain query must not get the answer to an EDNS query */
    memcpy(b, a, sizeof(a));
    m = add_opt(b, n, 1232, 1);
    calls[0] = 0;
    CHECK(resolve_query((char *)b, m, "cache.test", ans, sizeof(ans), &alen));
    CHECK(resolve_query((char *)a, n, "cache.test", ans, sizeof(ans), &alen));
    CHECK(calls[0] == 2);
}

static void inject(const unsigned char *q, DWORD qlen, DWORD alen) {
    static char answer[DOH_MAX_ANSWER];
    WINDIVERT_IPHDR ip;
    WINDIVERT_UDPHDR udp;
    doh_job_t *job = calloc(1, sizeof(*job) + 1);

    memset(&ip, 0, sizeof(ip)); memset(&udp, 0, sizeof(udp));
    ip.SrcAddr = 0x0A; ip.DstAddr = 0x0B;
    udp.SrcPort = htons(5555); udp.DstPort = htons(53);
    memset(answer, 0, sizeof(answer));
    memcpy(answer, q, qlen);
    answer[2] = (char)0x81; answer[7] = 5; answer[11] = 0;
    inject_answer(job, &ip, NULL, &udp, answer, alen, udp_payload_limit((const char *)q, qlen));
    free(job);
}
#define PAYLOAD (sent_len - 28)
#define FLAGS   ((unsigned char)sent[28 + 2])

static void test_inject(void) {
    unsigned char q[400];
    DWORD n = build_query("big.test", q, sizeof(q)), m;

    divert_tcp = (HANDLE)1;
    inject(q, n, 400);
    CHECK(PAYLOAD == 400 && !(FLAGS & 2));
    CHECK(((PWINDIVERT_IPHDR)sent)->SrcAddr == 0x0B && ((PWINDIVERT_IPHDR)sent)->DstAddr == 0x0A);
    CHECK(((PWINDIVERT_UDPHDR)(sent + 20))->DstPort == htons(5555));
    inject(q, n, 600);               /* no EDNS: 512 at most */
    CHECK(PAYLOAD == n && (FLAGS & 2) && sent[28 + 7] == 0);
    m = add_opt(q, n, 1232, 0);
    inject(q, m, 600);
    CHECK(PAYLOAD == 600 && !(FLAGS & 2));
    inject(q, m, 1300);
    CHECK(PAYLOAD == n && (FLAGS & 2));
    q[n + 3] = 0xFF;                 /* a huge buffer: still a safe packet */
    inject(q, m, 1401);
    CHECK(PAYLOAD == n && (FLAGS & 2));
    divert_tcp = NULL;               /* no DNS over TCP to retry with */
    q[11] = 0;
    inject(q, n, 600);
    CHECK(PAYLOAD == 600 && !(FLAGS & 2));
}

static void test_names(void) {
    unsigned char q[300];
    char name[256];
    DWORD n;

    load_local_suffixes();
    CHECK(name_is_local("printer") && name_is_local("nas.local") && name_is_local("a.b.lan"));
    CHECK(!name_is_local("discord.com") && !name_is_local("notlocal.com") && !name_is_local(""));
    CHECK(name_is_local("1.1.168.192.in-addr.arpa") && !name_is_local("8.8.8.8.in-addr.arpa"));

    n = build_query("Discord.COM", q, sizeof(q));
    CHECK(dns_read_qname(q, n, name, sizeof(name)) && !strcmp(name, "discord.com"));
    CHECK(!dns_read_qname(q, 16, name, sizeof(name)));
    q[12] = 0xC0;                    /* a pointer in a question */
    CHECK(!dns_read_qname(q, n, name, sizeof(name)));
    q[12] = 60;                      /* label longer than the packet */
    CHECK(!dns_read_qname(q, n, name, sizeof(name)));

    plain_ports[3] = 0x1234;
    CHECK(is_plain_port(0x1234) && !is_plain_port(0x4321) && !is_plain_port(0));
    plain_ports[3] = 0;
}

/* Addresses in an answer reach the TLS split: a SYN to them is shifted. */
static int shifted(uint8_t last) {
    helloseg_flow_t f;
    unsigned char me[4] = {10, 0, 0, 1}, ip[4] = {10, 0, 0, last};
    uint32_t seq = 100;
    static uint16_t port = 1;
    memset(&f, 0, sizeof(f));
    memcpy(f.src, me, 4); memcpy(f.dst, ip, 4);
    f.srcport = port++; f.dstport = 443;
    return recsplit_out(&f, RECSPLIT_SYN, &seq, 0, NULL, 0, GetTickCount64()) == RECSPLIT_CHANGED;
}
static void test_addresses(void) {
    unsigned char a[200];
    UINT n = build_query("discord.com", a, sizeof(a)), q = n;

    recsplit_enable(0);
    a[7] = 3;                        /* a CNAME, then two addresses */
    memcpy(a + n, "\xC0\x0C\0\5\0\1\0\0\0\x3C\0\2\xC0\x0C", 14); n += 14;
    memcpy(a + n, "\xC0\x0C\0\1\0\1\0\0\0\x3C\0\4\x0A\0\0\7", 16); n += 16;
    memcpy(a + n, "\xC0\x0C\0\1\0\1\0\0\0\x3C\0\4\x0A\0\0\x8", 16); n += 16;
    for (UINT cut = 0; cut < q + 14 + 16; cut++)
        note_addresses("discord.com", a, cut);           /* cut off anywhere: no harm */
    CHECK(!shifted(7));
    note_addresses("other.test", a, n);
    CHECK(!shifted(7));
    note_addresses("discord.com", a, n);
    CHECK(shifted(7) && shifted(8) && !shifted(9));
}

static void test_providers(void) {
    provider_num = 0;
    CHECK(parse_providers("quad9,https://dns.example:8443/q") && provider_num == 3);
    CHECK(providers[0].host_is_ip && !providers[2].host_is_ip && providers[2].port == 8443);
    CHECK(is_server_host("dns.example") && !is_server_host("example"));
    provider_num = 0;
    CHECK(parse_providers("https://[2606:4700:4700::1111]/dns-query") && providers[0].host_is_ip);
    provider_num = 0;
    CHECK(!parse_providers("http://1.1.1.1/") && !parse_providers("nobody") && !parse_providers(""));
    provider_num = 0;
}

/* One part per process, so the Makefile can run them at the same time. */
int main(int argc, char *argv[]) {
    const char *part = argc > 1 ? argv[1] : "";
    (void)doh_exchange;
    setvbuf(stdout, NULL, _IONBF, 0);
    if (!strcmp(part, "pure")) {
        test_providers();
        test_names();
        test_inject();
        test_addresses();
        return DONE("doh pure");
    }
    parse_providers("cloudflare,google");
    if (!strcmp(part, "state")) {
        test_state();
        return DONE("doh state");
    }
    start_probe();
    if (!strcmp(part, "failover"))
        test_failover();
    else if (!strcmp(part, "cache"))
        test_cache();
    else {
        printf("unknown part\n");
        return 2;
    }
    return DONE(part);
}
