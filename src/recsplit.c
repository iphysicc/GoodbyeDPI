/*
 * TLS ClientHello in two records, see recsplit.h.
 * The packet loop owns the flows; the DoH threads add addresses, hence the lock.
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include "recsplit.h"

#define SHIFT 5                       /* size of a TLS record header */

#define MAX_FLOWS 512
#define MAX_HOSTS 128
#define MAX_ADDRS 512
#define HOST_LEN  128

#define LEARN_RESETS    2             /* resets of a host ... */
#define LEARN_WINDOW_MS 600000        /* ... within this time */
#define RESET_MS        5000          /* a DPI reset comes right after the ClientHello */
#define GIVE_UP_MS      3000          /* the client closed without an answer after this */
#define SENDS_FAILED    3             /* the ClientHello was sent so many times */
#define FAILS_KNOWN     4             /* failures in a row: a built-in or proven host */
#define OFF_PROVEN_MS   120000        /* worked before, the network may be the cause */
#define OFF_MS          3600000
#define STALLS          2             /* unanswered ClientHellos within LEARN_WINDOW_MS, */
#define STALL_GAP_MS    10000         /* not from the same outage */
#define ALERT_MAX       64            /* a refusal is a TLS alert of a few bytes */

/* Hosts blocked in Turkey whose servers accept the split; subdomains included. */
static const char *const builtin[] = {
#ifndef RECSPLIT_NO_LIST               /* tools/live-test.ps1: only learning */
    "discord.com", "discord.gg", "discordapp.com", "discordapp.net",
    "wattpad.com", "roblox.com", "pastebin.com",
#else
    "list.invalid",
#endif
};

/* Not blocked, and stop answering after fake packets or TCP fragments (measured). */
static const char *const builtin_plain[] = {
#ifndef RECSPLIT_NO_LIST
    "turkiye.gov.tr",
#else
    "list.invalid",
#endif
};

typedef struct {
    char name[HOST_LEN];              /* empty: free */
    uint64_t used;
    int known;                        /* in the built-in list */
    int wanted;
    int proven;                       /* a server answered to a split ClientHello */
    int fails;                        /* in a row */
    int resets;
    uint64_t first_reset;
    uint64_t off_until;
    int plain;                        /* no tricks at all */
    int stalls;
    uint64_t first_stall;
} host_t;

typedef struct {
    int host;                         /* -1: free */
    int is_ipv6;
    uint32_t addr[4];
    uint64_t used;
} addr_t;

typedef struct {
    uint64_t seen;                    /* 0: free */
    helloseg_flow_t flow;
    int shifted;
    uint32_t isn;                     /* the client's own */
    uint64_t hello;                   /* time of the first ClientHello, 0: not yet */
    uint32_t server_next;             /* first byte the server would answer with */
    int sends;
    int done;                         /* outcome counted */
    char name[HOST_LEN];
} flow_t;

static SRWLOCK lock = SRWLOCK_INIT;
static int enabled = 0, verbose_log = 0;
static host_t hosts[MAX_HOSTS];
static addr_t addrs[MAX_ADDRS];
static flow_t flows[MAX_FLOWS];

void recsplit_enable(int verbose) {
    AcquireSRWLockExclusive(&lock);
    for (int i = 0; i < MAX_ADDRS; i++)
        addrs[i].host = -1;
    verbose_log = verbose;
    enabled = 1;
    ReleaseSRWLockExclusive(&lock);
}

static int in_list(const char *name, const char *const *list, size_t count) {
    size_t len = strlen(name);
    for (size_t i = 0; i < count; i++) {
        size_t n = strlen(list[i]);
        if (len >= n && strcmp(name + len - n, list[i]) == 0 &&
            (len == n || name[len - n - 1] == '.'))
            return 1;
    }
    return 0;
}

static int is_builtin(const char *name) {
    return in_list(name, builtin, sizeof(builtin) / sizeof(builtin[0]));
}

static int is_builtin_plain(const char *name) {
    return in_list(name, builtin_plain, sizeof(builtin_plain) / sizeof(builtin_plain[0]));
}

static int host_find(const char *name) {
    for (int i = 0; i < MAX_HOSTS; i++)
        if (hosts[i].name[0] && strcmp(hosts[i].name, name) == 0)
            return i;
    return -1;
}

static int host_get(const char *name, uint64_t now) {
    int slot = host_find(name);

    if (slot < 0) {
        slot = 0;
        for (int i = 0; i < MAX_HOSTS; i++) {
            if (!hosts[i].name[0]) {
                slot = i;
                break;
            }
            if (hosts[i].used < hosts[slot].used)
                slot = i;
        }
        for (int i = 0; i < MAX_ADDRS; i++)
            if (addrs[i].host == slot)
                addrs[i].host = -1;
        memset(&hosts[slot], 0, sizeof(hosts[slot]));
        strcpy(hosts[slot].name, name);
        hosts[slot].known = hosts[slot].wanted = is_builtin(name);
        hosts[slot].plain = is_builtin_plain(name);
    }
    hosts[slot].used = now;
    return slot;
}

static addr_t *addr_find(int is_ipv6, const uint32_t addr[4]) {
    for (int i = 0; i < MAX_ADDRS; i++)
        if (addrs[i].host >= 0 && addrs[i].is_ipv6 == is_ipv6 &&
            memcmp(addrs[i].addr, addr, sizeof(addrs[i].addr)) == 0)
            return &addrs[i];
    return NULL;
}

static void addr_add(int host, int is_ipv6, const uint32_t addr[4], uint64_t now) {
    addr_t *a = addr_find(is_ipv6, addr);

    if (a && hosts[a->host].wanted && !hosts[host].wanted)
        return;                                   /* shared address: the blocked host counts */
    if (!a) {
        a = &addrs[0];
        for (int i = 0; i < MAX_ADDRS; i++) {
            if (addrs[i].host < 0) {
                a = &addrs[i];
                break;
            }
            if (addrs[i].used < a->used)
                a = &addrs[i];
        }
    }
    a->host = host;
    a->is_ipv6 = is_ipv6;
    memcpy(a->addr, addr, sizeof(a->addr));
    a->used = now;
}

static flow_t *flow_find(const helloseg_flow_t *flow) {
    for (int i = 0; i < MAX_FLOWS; i++)
        if (flows[i].seen && memcmp(&flows[i].flow, flow, sizeof(*flow)) == 0)
            return &flows[i];
    return NULL;
}

static flow_t *flow_new(const helloseg_flow_t *flow, const char *name, uint64_t now) {
    flow_t *f = &flows[0];

    for (int i = 0; i < MAX_FLOWS && f->seen; i++)
        if (flows[i].seen < f->seen)
            f = &flows[i];
    memset(f, 0, sizeof(*f));
    f->seen = now ? now : 1;
    f->flow = *flow;
    strcpy(f->name, name);
    return f;
}

/* The outcome of a split ClientHello. */
static void host_result(flow_t *f, int ok, uint64_t now) {
    int i = host_find(f->name);

    f->done = 1;
    if (i < 0)
        return;
    if (ok) {
        hosts[i].fails = 0;
        hosts[i].proven = 1;
        return;
    }
    if (++hosts[i].fails < (hosts[i].known || hosts[i].proven ? FAILS_KNOWN : 1))
        return;
    hosts[i].fails = 0;
    hosts[i].off_until = now + (hosts[i].proven ? OFF_PROVEN_MS : OFF_MS);
    if (!hosts[i].known && !hosts[i].proven)
        hosts[i].wanted = hosts[i].resets = 0;    /* learned wrongly */
    if (verbose_log)
        printf("TLS split: %s does not answer, back to the normal way\n", f->name);
}

/* A ClientHello sent the normal way was reset. */
static void host_reset(flow_t *f, uint64_t now) {
    host_t *h = &hosts[host_get(f->name, now)];

    f->done = 1;
    if (is_builtin_plain(f->name) || now < h->off_until)
        return;
    if (!h->wanted) {
        if (!h->resets || now - h->first_reset > LEARN_WINDOW_MS) {
            h->resets = 0;
            h->first_reset = now;
        }
        if (++h->resets < LEARN_RESETS)
            return;
        h->plain = h->stalls = 0;
        h->wanted = 1;
        if (verbose_log)
            printf("TLS split: %s was reset repeatedly, splitting from now on\n", f->name);
    }
    addr_add((int)(h - hosts), f->flow.is_ipv6, f->flow.dst, now);
}

static int can_split(const unsigned char *d, unsigned int len) {
    return len >= RECSPLIT_CUT && d[0] == 0x16 && d[1] == 0x03 && d[5] == 0x01 &&
           (((unsigned int)d[3] << 8) | d[4]) > RECSPLIT_FIRST;
}

void recsplit_head(const unsigned char *data, unsigned char head[RECSPLIT_HEAD]) {
    unsigned int rest = (((unsigned int)data[3] << 8) | data[4]) - RECSPLIT_FIRST;

    memcpy(head, data, RECSPLIT_CUT);
    head[3] = 0;
    head[4] = RECSPLIT_FIRST;
    memcpy(head + RECSPLIT_CUT, data, 3);
    head[RECSPLIT_CUT + 3] = (unsigned char)(rest >> 8);
    head[RECSPLIT_CUT + 4] = (unsigned char)rest;
}

static int handle_syn(const helloseg_flow_t *flow, uint32_t *seq, unsigned int len, uint64_t now) {
    flow_t *f = flow_find(flow);
    addr_t *a;

    if (!f || !f->shifted || f->isn != *seq) {
        if (f)
            f->seen = 0;                          /* the port is used again */
        a = addr_find(flow->is_ipv6, flow->dst);
        /* a SYN with data (TCP Fast Open) leaves no room */
        if (!a || len || !hosts[a->host].wanted || now < hosts[a->host].off_until)
            return RECSPLIT_NONE;
        a->used = hosts[a->host].used = now;
        f = flow_new(flow, hosts[a->host].name, now);
        f->shifted = 1;
        f->isn = *seq;
    }
    *seq -= SHIFT;
    return RECSPLIT_CHANGED;
}

static int handle_out(const helloseg_flow_t *flow, int flags, uint32_t *seq, uint32_t ack,
                      const unsigned char *data, unsigned int len, uint64_t now)
{
    flow_t *f = flow_find(flow);

    if (!f || !f->shifted)
        return RECSPLIT_NONE;
    if (*seq == f->isn + 1 && (len || !f->hello)) {
        if (!len) {                               /* handshake, or closed without data */
            *seq -= SHIFT;
            return RECSPLIT_CHANGED;
        }
        /* only a retransmission may end at the cut */
        if (!can_split(data, len) || (len == RECSPLIT_CUT && !f->hello)) {
            int i = host_find(f->name);
            if (f->hello)
                return RECSPLIT_NONE;
            if (i >= 0)
                hosts[i].off_until = now + OFF_MS;
            f->seen = 0;
            return RECSPLIT_ABORT;
        }
        if (!f->hello) {
            f->hello = now ? now : 1;
            f->server_next = ack;
        }
        if (++f->sends == SENDS_FAILED && !f->done)
            host_result(f, 0, now);
        *seq -= SHIFT;
        return RECSPLIT_HELLO;
    }
    if ((flags & (RECSPLIT_FIN | RECSPLIT_RST)) && (flags & RECSPLIT_ACK) && f->hello && !f->done) {
        if (ack != f->server_next)
            host_result(f, ack - f->server_next > ALERT_MAX, now);
        else if (now - f->hello >= GIVE_UP_MS)
            host_result(f, 0, now);
    }
    return RECSPLIT_NONE;
}

int recsplit_out(const helloseg_flow_t *flow, int flags, uint32_t *seq, uint32_t ack,
                 const unsigned char *data, unsigned int len, uint64_t now_ms)
{
    int r = RECSPLIT_NONE;

    AcquireSRWLockExclusive(&lock);
    if (enabled)
        r = (flags & RECSPLIT_SYN) ? handle_syn(flow, seq, len, now_ms)
                                   : handle_out(flow, flags, seq, ack, data, len, now_ms);
    ReleaseSRWLockExclusive(&lock);
    return r;
}

int recsplit_in(const helloseg_flow_t *flow, int flags, uint32_t seq, uint32_t *ack,
                uint64_t now_ms)
{
    int r = RECSPLIT_NONE;
    flow_t *f;

    AcquireSRWLockExclusive(&lock);
    f = enabled ? flow_find(flow) : NULL;
    if (f && f->shifted && (flags & RECSPLIT_SYN) && *ack == f->isn + 1) {
        f->seen = 0;                              /* an earlier SYN went out unchanged */
        f = NULL;
    }
    if (f) {
        /* acknowledges the SYN, or a FIN that came without data */
        if (f->shifted && (flags & RECSPLIT_ACK) && *ack - (f->isn + 1 - SHIFT) <= 1) {
            *ack += SHIFT;
            r = RECSPLIT_CHANGED;
        }
        if ((flags & (RECSPLIT_FIN | RECSPLIT_RST)) && f->hello && !f->done) {
            if (f->shifted)
                host_result(f, seq - f->server_next > ALERT_MAX, now_ms);
            else if ((flags & RECSPLIT_RST) && seq == f->server_next &&
                     now_ms - f->hello <= RESET_MS)
                host_reset(f, now_ms);
            f->done = 1;
        }
    }
    ReleaseSRWLockExclusive(&lock);
    return r;
}

/* The ClientHello was sent again and again: the server got no usable one. A single
 * retransmission is everyday packet loss. */
static void host_stall(const char *name, uint64_t now) {
    host_t *h = &hosts[host_get(name, now)];

    if (h->plain && !is_builtin_plain(name))
        h->plain = h->stalls = 0;                 /* the tricks were not the cause */
    else if (h->wanted || h->plain || (h->stalls && now - h->first_stall < STALL_GAP_MS))
        return;
    else if (!h->stalls || now - h->first_stall > LEARN_WINDOW_MS) {
        h->first_stall = now;
        h->stalls = 1;
    }
    else if (++h->stalls >= STALLS)
        h->plain = 1;
    if (!h->plain)
        return;
    if (verbose_log)
        printf("TLS split: %s does not answer, no tricks from now on\n", name);
}

int recsplit_hello(const helloseg_flow_t *flow, uint32_t ack, const char *host,
                   unsigned int len, uint64_t now_ms)
{
    char name[HOST_LEN];
    flow_t *f;
    addr_t *a;
    int i, plain = 0;

    if (host && (!len || len >= sizeof(name)))
        return 0;

    AcquireSRWLockExclusive(&lock);
    if (enabled && !host) {
        /* the SNI is in a later segment: go by the address */
        a = addr_find(flow->is_ipv6, flow->dst);
        plain = a && hosts[a->host].plain;
    }
    else if (enabled) {
        memcpy(name, host, len);
        name[len] = 0;
        f = flow_find(flow);
        if (!f || (!f->shifted && f->server_next != ack)) {
            if (f)
                f->seen = 0;
            f = flow_new(flow, name, now_ms);
            f->hello = now_ms ? now_ms : 1;
            f->server_next = ack;
        }
        if (!f->shifted && ++f->sends == SENDS_FAILED)
            host_stall(name, now_ms);
        i = is_builtin(name) || is_builtin_plain(name) ? host_get(name, now_ms) : host_find(name);
        if (i >= 0) {
            hosts[i].used = now_ms;
            plain = hosts[i].plain;
            /* for the next connection to this address */
            if (hosts[i].wanted || plain)
                addr_add(i, flow->is_ipv6, flow->dst, now_ms);
        }
    }
    ReleaseSRWLockExclusive(&lock);
    return plain;
}

void recsplit_address(const char *host, int is_ipv6, const void *addr, uint64_t now_ms) {
    uint32_t a[4] = {0};
    int i;

    if (!host[0] || strlen(host) >= HOST_LEN)
        return;
    memcpy(a, addr, is_ipv6 ? 16 : 4);
    AcquireSRWLockExclusive(&lock);
    if (enabled) {
        i = is_builtin(host) || is_builtin_plain(host) ? host_get(host, now_ms) : host_find(host);
        if (i >= 0 && (hosts[i].wanted || hosts[i].plain))
            addr_add(i, is_ipv6, a, now_ms);
    }
    ReleaseSRWLockExclusive(&lock);
}
