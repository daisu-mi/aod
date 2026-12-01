/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Daisuke Miyamoto
 *
 * aod-kld: Anti OS Detection, pfil KLD port for modern FreeBSD.
 * Lineage: daisu-mi/aod (2001, FreeBSD 4.3 kernel patch).
 * Research/defensive use. Run in an isolated VM.
 *
 * Written against FreeBSD release/15.1.0 (PFIL_VERSION 2).
 *
 * Everything is done from two pfil hooks on the IPv4 head and two on the
 * IPv6 head.  No kernel source is changed.
 *
 *   out: TTL, DF, IP id, window and option order on SYN and SYN|ACK,
 *        ack field of bare RST, ICMP echo reply code
 *   in:  replies to odd-flag probes, ECN stripping
 *
 * Initial sequence numbers are imitated as well (see aod_isn_clock).
 *
 * Every network stack (vnet) is hooked and has its own setting, so a jail
 * with its own stack can look like one system while the host and the other
 * jails look like others.  A jail sets its own net.inet.tcp.emu_kind;
 * net.inet.tcp.emu_lock=1 then keeps root inside that jail from changing
 * it again.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/queue.h>
#include <sys/time.h>
#include <sys/epoch.h>
#include <sys/jail.h>
#include <sys/module.h>
#include <sys/proc.h>
#include <sys/mbuf.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/libkern.h>

#include <machine/atomic.h>
#include <machine/in_cksum.h>

#include <net/if.h>
#include <net/if_var.h>
#include <net/ethernet.h>
#include <net/pfil.h>
#include <net/vnet.h>

#include <netinet/in.h>
#include <netinet/in_systm.h>
#include <netinet/in_var.h>
#include <netinet/in_pcb.h>
#include <netinet/ip.h>
#include <netinet/ip_var.h>
#include <netinet/ip_icmp.h>
#include <netinet/tcp.h>
#include <netinet/tcp_var.h>
#include <netinet/ip6.h>
#include <netinet/icmp6.h>
#include <netinet6/in6_var.h>
#include <netinet6/ip6_var.h>
#include <netinet6/scope6_var.h>

#include "aod.h"

/* defined in tcp_subr.c; tcp_var.h has the V_ macro but no declaration */
VNET_DECLARE(int, tcp_ts_offset_per_conn);

#define	AOD_WIN4(w)	{ { (w), (w) }, { (w), (w) } }

/*
 * 1 to 5: values from the last 2001 version (legacy/src/netinet).
 *         FreeBSD (1) is left as the kernel sends it, as in the original.
 * 6, 7:   values from nmap-os-db of nmap 7.98.
 */
static const struct aod_profile aod_profiles[AOD_EMU_MAX + 1] = {
	[AOD_EMU_OFF] = { .kind = AOD_EMU_OFF },
	[AOD_EMU_FREEBSD] = { .kind = AOD_EMU_FREEBSD },
	[AOD_EMU_NETBSD] = {
		.kind = AOD_EMU_NETBSD,
		.synack_win = AOD_WIN4(0x4000), .syn_win = 0x4000,
		.ttl = 64, .icmp_ttl = 255,
		.set_df = AOD_DF_OFF, .ipid_stride = 1,
		.null_reply = AOD_NULL_RSTACK,
	},
	[AOD_EMU_WINDOWS] = {
		.kind = AOD_EMU_WINDOWS,
		.synack_win = AOD_WIN4(0x2017), .syn_win = 0x2000,
		.ttl = 128, .icmp_ttl = 128,
		.set_df = AOD_DF_ON, .ipid_stride = 256,
		.null_reply = AOD_NULL_RSTACK_SEQ, .echo_code0 = 1,
	},
	[AOD_EMU_WIN2K] = {
		.kind = AOD_EMU_WIN2K,
		.synack_win = AOD_WIN4(0x402e), .syn_win = 0x4000,
		.ttl = 128, .icmp_ttl = 128,
		.set_df = AOD_DF_ON, .ipid_stride = 1,
		.null_reply = AOD_NULL_RSTACK_SEQ,
		.synfin_reply = AOD_SYNFIN_DROP, .echo_code0 = 1,
	},
	[AOD_EMU_CISCO] = {
		.kind = AOD_EMU_CISCO,
		.synack_win = AOD_WIN4(0x1020), .syn_win = 0x1020,
		.ttl = 255, .icmp_ttl = 255,
		.set_df = AOD_DF_OFF, .ipid_stride = 1,
		.ipid_zero_on_syn = 1,
		.null_reply = AOD_NULL_RSTACK,
	},
	/*
	 * The entry "Linux 4.15 - 5.19" of Nmap's database: window scale 7 and
	 * one timestamp offset per peer host, which the entry asks for
	 * (TS=9|A).  Linux has used an offset per connection since 4.10, so a
	 * real host no longer matches that entry exactly; this personality
	 * does.
	 */
	[AOD_EMU_LINUX] = {
		.kind = AOD_EMU_LINUX,
		/* 44 * 1460 without timestamps, 45 * 1448 with */
		.synack_win = { { 0xfaf0, 0xfaf0 }, { 0xfe88, 0xfe88 } },
		.syn_win = 0xfaf0,
		/* over IPv6 the MSS is 1440: 45 * 1440, and 45 * 1428 with timestamps */
		.synack_win6 = { { 0xfd20, 0xfd20 }, { 0xfb04, 0xfb04 } },
		.syn_win6 = 0xfd20,
		.ttl = 64, .icmp_ttl = 64,
		.opt_order = AOD_OPT_LINUX, .wscale = 7,
		.ts_per_host = 1,
		/* id 0 on SYN|ACK and RST, counting on everything else */
		.ipid_stride = 1, .ipid_tcp_only = 1, .ipid_jitter = 1,
		.isn_clock = 1,
		.synfin_reply = AOD_SYNFIN_DROP,
		.echo_code6 = 1, .flow6 = 1,
	},
	[AOD_EMU_WIN11] = {
		.kind = AOD_EMU_WIN11,
		.synack_win = { { 0xff70, 0xffff }, { 0xffdc, 0xffff } },
		/*
		 * Windows rounds 65535 down to a multiple of the smallest
		 * segment it allows: 536 (524 with timestamps) over IPv4,
		 * 1220 (1208) over IPv6.  0xfed0 is measured on Windows 11;
		 * 0xfc94 follows from the rule and is not measured.
		 */
		.synack_win6 = { { 0xfc94, 0xffff }, { 0xfed0, 0xffff } },
		.syn_win = 0xfaf0,
		.syn_win6 = 0xfd20,	/* 45 * 1440, as the Windows 11 guest sent */
		.isn_clock = 2,
		.ttl = 128, .icmp_ttl = 128,
		.ipid_stride = 1,
		.opt_order = AOD_OPT_WINDOWS, .wscale = 8,
		.no_ecn = 1, .ts_per_host = 1,
		/* accepts timestamps when asked, never asks for them */
		.strip_ts = 1,
		.null_reply = AOD_NULL_RSTACK,
		.synfin_reply = AOD_SYNFIN_RSTACK, .rst_noack = 1,
		.rst_ack_other = 1, .rst_ack_seq6 = 1, .echo_code0 = 1,
		.na_lladdr = 1, .pp_nexthdr = 40,
	},
	/*
	 * RHEL 9.9 (kernel 5.14.0-741.20.1.el9_9) as we measured it: as
	 * AOD_EMU_LINUX, but with timestamp offsets per connection (FreeBSD's
	 * default too).  Nmap 7.98 gives the real host no exact match, and this
	 * personality the same guesses.
	 */
	[AOD_EMU_LINUX7] = {
		.kind = AOD_EMU_LINUX7,
		.synack_win = { { 0xfaf0, 0xfaf0 }, { 0xfe88, 0xfe88 } },
		.syn_win = 0xfaf0,
		.synack_win6 = { { 0xfd20, 0xfd20 }, { 0xfb04, 0xfb04 } },
		.syn_win6 = 0xfd20,
		.ttl = 64, .icmp_ttl = 64,
		.opt_order = AOD_OPT_LINUX, .wscale = 7,
		.ipid_stride = 1, .ipid_tcp_only = 1, .ipid_jitter = 1,
		.isn_clock = 1,
		.synfin_reply = AOD_SYNFIN_DROP,
		.echo_code6 = 1, .flow6 = 1,
	},
};

/* One set per network stack. */
VNET_DEFINE_STATIC(int, aod_kind) = AOD_EMU_OFF;
VNET_DEFINE_STATIC(int, aod_lock);
VNET_DEFINE_STATIC(volatile u_int, aod_ipid);	/* next IP id, host order */
VNET_DEFINE_STATIC(pfil_hook_t, aod_out_hook);
VNET_DEFINE_STATIC(pfil_hook_t, aod_in_hook);
VNET_DEFINE_STATIC(pfil_hook_t, aod_out6_hook);
VNET_DEFINE_STATIC(pfil_hook_t, aod_in6_hook);
VNET_DEFINE_STATIC(int, aod_saved_ts_per_conn) = -1;	/* -1: not touched */

/*
 * Imitated initial sequence numbers.
 *
 * Under a Linux or Windows 11 personality the SYN|ACK of an accepted
 * connection gets the number the imitated system would give it: a keyed
 * hash of the four-tuple plus a clock.  Linux adds the time in units of
 * 64 ns (net/core/secure_seq.c, seq_scale).  For Windows 11 we have no
 * source: on one source port the numbers of our guest grew by about
 * 333,800 per second, which a count every 3 microseconds gives.  Seen from
 * one source port the numbers then grow as those of the real system do;
 * seen from changing ports they look random, as theirs do.
 *
 * The stack keeps its own numbers.  The difference is remembered per
 * connection and applied to every segment: sequence numbers on the way
 * out, acknowledgment numbers and SACK blocks on the way in.  Such a
 * connection stops working when the module is unloaded.  The personalities
 * of 2001 keep the stack's numbers.
 *
 * A hook sees packets, not the state of the stack, so no reset and no FIN
 * removes an entry.  They only mark it as over, and an entry that is over
 * is given up first when the table is full.  A new connection between the
 * same addresses and ports is known by its SYN|ACK and gets a new number.
 *
 * Every entry is on one of three queues, so that making room looks at
 * three entries and not at the whole table: the connections that are over
 * (the reset ones first), the ones whose SYN|ACK was never acknowledged,
 * and the others, each in the order they were last used.
 */
#ifndef AOD_ISN_MAX
#define	AOD_ISN_MAX	15360	/* connections remembered; as the syncache */
#endif
#define	AOD_ISN_HASH	(AOD_ISN_MAX / 16)
#define	AOD_ISN_IDLE	(300 * SBT_1S)		/* silent this long */
#define	AOD_ISN_OVER	(60 * SBT_1S)		/* closed this long (2 MSL) */
#define	AOD_ISN_HALF	(30 * SBT_1S)		/* never acknowledged */
#define	AOD_C_ACKED	0x01	/* the peer acknowledged something */
#define	AOD_C_RST	0x02	/* a reset the stack sent or would accept */
#define	AOD_C_FOUT	0x04	/* our FIN passed */
#define	AOD_C_FOUTACK	0x08	/* and was acknowledged */
#define	AOD_C_FIN	0x10	/* the peer's FIN passed */
#define	AOD_C_FINACK	0x20	/* and we acknowledged it */
#define	AOD_C_CLOSED	(AOD_C_FOUT | AOD_C_FOUTACK | AOD_C_FIN | AOD_C_FINACK)
#define	MTAG_AOD	0x616f6401	/* a segment this module built */
struct aod_conn {
	LIST_ENTRY(aod_conn) link;
	struct in6_addr	laddr, faddr;	/* IPv4 in the last 32 bits */
	uint16_t	lport, fport;	/* network byte order */
	uint32_t	delta;		/* imitated minus the stack's number */
	/* the next four are in network byte order, the stack's own numbers */
	uint32_t	iss;		/* sequence number of the SYN|ACK */
	uint32_t	rcvnxt;		/* acknowledgment we sent last */
	uint32_t	fin_out;	/* what acknowledges our FIN */
	uint32_t	fin_in;		/* what acknowledges the peer's FIN */
	uint8_t		flags;
	uint8_t		q;		/* the queue it is on */
	sbintime_t	last;
	TAILQ_ENTRY(aod_conn) qlink;
};
LIST_HEAD(aod_connhead, aod_conn);
TAILQ_HEAD(aod_connq, aod_conn);
#define	AOD_Q_OVER	0
#define	AOD_Q_HALF	1
#define	AOD_Q_LIVE	2
#define	AOD_Q_NONE	3

static MALLOC_DEFINE(M_AODISN, "aod_isn", "aod imitated sequence numbers");

VNET_DEFINE_STATIC(struct mtx, aod_isn_mtx);
VNET_DEFINE_STATIC(struct aod_connhead *, aod_isn_tbl);
VNET_DEFINE_STATIC(int, aod_isn_n);		/* entries in the table */
VNET_DEFINE_STATIC(struct aod_connq, aod_isn_q[3]);
VNET_DEFINE_STATIC(uint32_t, aod_isn_key[2]);	/* keys of the hashes */
#define	AOD_IDB		256			/* buckets of the Linux-style IP id */
VNET_DEFINE_STATIC(uint32_t, aod_idb_id[AOD_IDB]);
VNET_DEFINE_STATIC(uint32_t, aod_idb_ms[AOD_IDB]);
#define	V_aod_isn_mtx		VNET(aod_isn_mtx)
#define	V_aod_isn_tbl		VNET(aod_isn_tbl)
#define	V_aod_isn_n		VNET(aod_isn_n)
#define	V_aod_isn_q		VNET(aod_isn_q)
#define	V_aod_isn_key		VNET(aod_isn_key)
#define	V_aod_idb_id		VNET(aod_idb_id)
#define	V_aod_idb_ms		VNET(aod_idb_ms)
#define	V_aod_kind		VNET(aod_kind)
#define	V_aod_lock		VNET(aod_lock)
#define	V_aod_ipid		VNET(aod_ipid)
#define	V_aod_out_hook		VNET(aod_out_hook)
#define	V_aod_in_hook		VNET(aod_in_hook)
#define	V_aod_out6_hook		VNET(aod_out6_hook)
#define	V_aod_in6_hook		VNET(aod_in6_hook)
#define	V_aod_saved_ts_per_conn	VNET(aod_saved_ts_per_conn)

/*
 * The kernel gives every connection its own timestamp offset by default.
 * Linux and Windows keep one clock per peer, and nmap measures that.
 * Works on the current vnet, as everything below does.
 */
static void
aod_apply_ts(const struct aod_profile *p)
{

	if (p->ts_per_host) {
		if (V_aod_saved_ts_per_conn < 0)
			V_aod_saved_ts_per_conn = V_tcp_ts_offset_per_conn;
		V_tcp_ts_offset_per_conn = 0;
	} else if (V_aod_saved_ts_per_conn >= 0) {
		V_tcp_ts_offset_per_conn = V_aod_saved_ts_per_conn;
		V_aod_saved_ts_per_conn = -1;
	}
}

static int
aod_sysctl_kind(SYSCTL_HANDLER_ARGS)
{
	int error, new;

	new = V_aod_kind;
	error = sysctl_handle_int(oidp, &new, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	if (new < AOD_EMU_OFF || new > AOD_EMU_MAX)
		return (EINVAL);
	if (V_aod_lock && jailed(req->td->td_ucred))
		return (EPERM);
	aod_apply_ts(&aod_profiles[new]);
	V_aod_kind = new;
	return (0);
}

/* Once set, nobody inside the jail can change the setting or clear this. */
static int
aod_sysctl_lock(SYSCTL_HANDLER_ARGS)
{
	int error, new;

	new = V_aod_lock;
	error = sysctl_handle_int(oidp, &new, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	if (new != 0 && new != 1)
		return (EINVAL);
	if (V_aod_lock && new == 0 && jailed(req->td->td_ucred))
		return (EPERM);
	V_aod_lock = new;
	return (0);
}

/* Same name as the 2001 version: net.inet.tcp.emu_kind */
SYSCTL_PROC(_net_inet_tcp, OID_AUTO, emu_kind,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE | CTLFLAG_VNET, NULL, 0,
    aod_sysctl_kind, "I",
    "Emulate another kind of tcp stacks (0 off, 1 FreeBSD, 2 NetBSD, "
    "3 Windows, 4 Windows 2000, 5 Cisco, 6 Linux (nmap database entry), "
    "7 Linux (as RHEL 9 measured), 8 Windows 11)");
SYSCTL_PROC(_net_inet_tcp, OID_AUTO, emu_lock,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE | CTLFLAG_VNET, NULL, 0,
    aod_sysctl_lock, "I",
    "Keep root inside a jail from changing emu_kind (cannot be cleared "
    "from inside)");

/* RFC 1624 incremental update. All values in network byte order. */
static uint16_t
aod_cksum_fixup(uint16_t cksum, uint16_t old, uint16_t new)
{
	uint32_t x;

	x = (uint16_t)~cksum + (uint16_t)~old + new;
	x = (x >> 16) + (x & 0xffff);
	x += x >> 16;
	return ((uint16_t)~x);
}

/* Replace len bytes (even, 16 bit aligned in the packet) and fix cksum. */
static void
aod_replace(uint8_t *dst, const uint8_t *src, int len, uint16_t *cksum)
{
	uint16_t o, n;
	int i;

	for (i = 0; i + 1 < len; i += 2) {
		memcpy(&o, dst + i, 2);
		memcpy(&n, src + i, 2);
		if (o == n)
			continue;
		memcpy(dst + i, &n, 2);
		if (cksum != NULL)
			*cksum = aod_cksum_fixup(*cksum, o, n);
	}
}

/* Spread every bit of the key over the low bits (a 32-bit integer mix). */
static uint32_t
aod_mix(uint32_t h)
{

	h ^= h >> 16;
	h *= 0x45d9f3b;
	h ^= h >> 16;
	h *= 0x45d9f3b;
	h ^= h >> 16;
	return (h);
}

/* The number as the imitated system builds it. */
static uint32_t
aod_isn_clock(int which, const struct in6_addr *laddr,
    const struct in6_addr *faddr, uint16_t lport, uint16_t fport)
{
	sbintime_t now;
	uint32_t h;

	h = laddr->s6_addr32[0] ^ laddr->s6_addr32[1] ^ laddr->s6_addr32[2] ^
	    laddr->s6_addr32[3];
	h = aod_mix(h ^ V_aod_isn_key[0]);
	h ^= faddr->s6_addr32[0] ^ faddr->s6_addr32[1] ^ faddr->s6_addr32[2] ^
	    faddr->s6_addr32[3];
	h = aod_mix(h ^ ((uint32_t)lport << 16) ^ fport ^ V_aod_isn_key[1]);
	now = sbinuptime();
	if (which == 1)
		return (h + (uint32_t)((uint64_t)sbttons(now) >> 6));
	return (h + (uint32_t)((uint64_t)sbttous(now) / 3));
}

static u_int
aod_isn_hash(const struct in6_addr *faddr, uint16_t lport, uint16_t fport)
{

	return (aod_mix(faddr->s6_addr32[0] ^ faddr->s6_addr32[1] ^
	    faddr->s6_addr32[2] ^ faddr->s6_addr32[3] ^
	    ((uint32_t)lport << 16) ^ fport) % AOD_ISN_HASH);
}

/* Find the entry of a connection.  Called with the mutex held. */
static struct aod_conn *
aod_isn_find(const struct in6_addr *laddr, const struct in6_addr *faddr,
    uint16_t lport, uint16_t fport)
{
	struct aod_conn *c;

	LIST_FOREACH(c, &V_aod_isn_tbl[aod_isn_hash(faddr, lport, fport)],
	    link) {
		if (c->lport == lport && c->fport == fport &&
		    IN6_ARE_ADDR_EQUAL(&c->faddr, faddr) &&
		    IN6_ARE_ADDR_EQUAL(&c->laddr, laddr))
			return (c);
	}
	return (NULL);
}

/* Take an entry out of the table.  Called with the mutex held. */
static void
aod_isn_free(struct aod_conn *c)
{

	if (c->q != AOD_Q_NONE)
		TAILQ_REMOVE(&V_aod_isn_q[c->q], c, qlink);
	LIST_REMOVE(c, link);
	V_aod_isn_n--;
	free(c, M_AODISN);
}

/*
 * Put an entry at its place on the queues after it was used.  Called with
 * the mutex held.
 */
static void
aod_isn_place(struct aod_conn *c)
{

	if (c->q != AOD_Q_NONE)
		TAILQ_REMOVE(&V_aod_isn_q[c->q], c, qlink);
	if ((c->flags & AOD_C_RST) != 0) {
		c->q = AOD_Q_OVER;
		TAILQ_INSERT_HEAD(&V_aod_isn_q[c->q], c, qlink);
		return;
	}
	if ((c->flags & AOD_C_CLOSED) == AOD_C_CLOSED)
		c->q = AOD_Q_OVER;
	else if ((c->flags & AOD_C_ACKED) == 0)
		c->q = AOD_Q_HALF;
	else
		c->q = AOD_Q_LIVE;
	TAILQ_INSERT_TAIL(&V_aod_isn_q[c->q], c, qlink);
}

/*
 * Make room for one entry in a full table: a connection that was reset or
 * that closed a while ago, else one whose SYN|ACK was not acknowledged for
 * a while, else one that was silent for a long time.  Called with the mutex
 * held.
 */
static __noinline void
aod_isn_expire(sbintime_t now)
{
	struct aod_conn *c;

	c = TAILQ_FIRST(&V_aod_isn_q[AOD_Q_OVER]);
	if (c != NULL && ((c->flags & AOD_C_RST) != 0 ||
	    now - c->last > AOD_ISN_OVER)) {
		aod_isn_free(c);
		return;
	}
	c = TAILQ_FIRST(&V_aod_isn_q[AOD_Q_HALF]);
	if (c != NULL && now - c->last > AOD_ISN_HALF) {
		aod_isn_free(c);
		return;
	}
	c = TAILQ_FIRST(&V_aod_isn_q[AOD_Q_LIVE]);
	if (c != NULL && now - c->last > AOD_ISN_IDLE)
		aod_isn_free(c);
}

/* Mark a segment this module built: its numbers are not translated. */
static void
aod_tag_own(struct mbuf *m)
{
	struct m_tag *t;

	t = m_tag_alloc(MTAG_AOD, 0, 0, M_NOWAIT);
	if (t != NULL)
		m_tag_prepend(m, t);
}

/*
 * Apply the imitated numbers to one TCP segment.  out: the segment leaves
 * this host.  Runs before everything else in the hooks, also when the
 * personality is off, so that connections that got such a number keep working.
 */
static void
aod_isn_segment(struct mbuf *m, void *iph, int hlen, bool v6, bool out)
{
	struct in6_addr laddr, faddr;
	struct aod_conn *c;
	struct tcphdr *th;
	uint16_t *sump;
	uint32_t old, new;
	uint8_t thflags, *cp, *end;
	sbintime_t now;
	int kind, thlen, tlen;
	bool imitate;

	if (V_aod_isn_tbl == NULL || (V_aod_isn_n == 0 &&
	    !aod_profiles[V_aod_kind].isn_clock))
		return;
	if (m->m_len < hlen + (int)sizeof(struct tcphdr) || !M_WRITABLE(m))
		return;
	/* a reply this module built keeps the numbers it was given */
	if (out && m_tag_locate(m, MTAG_AOD, 0, NULL) != NULL)
		return;
	th = (struct tcphdr *)((char *)iph + hlen);
	thlen = th->th_off << 2;
	if (thlen < (int)sizeof(struct tcphdr) || m->m_len < hlen + thlen)
		return;
	thflags = tcp_get_flags(th) & (TH_SYN | TH_ACK | TH_FIN | TH_RST);

	memset(&laddr, 0, sizeof(laddr));
	memset(&faddr, 0, sizeof(faddr));
	if (v6) {
		struct ip6_hdr *ip6 = iph;

		laddr = out ? ip6->ip6_src : ip6->ip6_dst;
		faddr = out ? ip6->ip6_dst : ip6->ip6_src;
		tlen = ntohs(ip6->ip6_plen) - thlen;
	} else {
		struct ip *ip = iph;

		laddr.s6_addr32[3] = out ? ip->ip_src.s_addr : ip->ip_dst.s_addr;
		faddr.s6_addr32[3] = out ? ip->ip_dst.s_addr : ip->ip_src.s_addr;
		tlen = ntohs(ip->ip_len) - hlen - thlen;
	}
	if (tlen < 0)
		tlen = 0;

	now = getsbinuptime();
	mtx_lock(&V_aod_isn_mtx);
	c = aod_isn_find(&laddr, &faddr, out ? th->th_sport : th->th_dport,
	    out ? th->th_dport : th->th_sport);
	kind = V_aod_kind;
	imitate = kind > AOD_EMU_FREEBSD && kind <= AOD_EMU_MAX &&
	    aod_profiles[kind].isn_clock != 0;
	if (c != NULL && out && (thflags == TH_SYN ||
	    (thflags == (TH_SYN | TH_ACK) && (c->iss != th->th_seq ||
	    c->rcvnxt != th->th_ack || (c->flags & AOD_C_RST) != 0)))) {
		/*
		 * The stack starts another connection between these
		 * addresses and ports: one it opens itself, or one it accepts
		 * (a SYN|ACK sent again has the same numbers as the first).
		 */
		if (thflags == TH_SYN || !imitate) {
			aod_isn_free(c);
			c = NULL;
		} else {
			c->delta = aod_isn_clock(aod_profiles[kind].isn_clock,
			    &laddr, &faddr, th->th_sport, th->th_dport) -
			    ntohl(th->th_seq);
			c->iss = th->th_seq;
			c->flags = 0;
		}
	} else if (c == NULL && out && imitate &&
	    thflags == (TH_SYN | TH_ACK)) {
		/* a connection is being accepted: give it the next number */
		if (V_aod_isn_n >= AOD_ISN_MAX)
			aod_isn_expire(now);
		if (V_aod_isn_n < AOD_ISN_MAX)
			c = malloc(sizeof(*c), M_AODISN, M_NOWAIT | M_ZERO);
		if (c != NULL) {
			c->laddr = laddr;
			c->faddr = faddr;
			c->lport = th->th_sport;
			c->fport = th->th_dport;
			c->delta = aod_isn_clock(aod_profiles[kind].isn_clock,
			    &laddr, &faddr, th->th_sport, th->th_dport) -
			    ntohl(th->th_seq);
			c->iss = th->th_seq;
			c->q = AOD_Q_NONE;
			LIST_INSERT_HEAD(&V_aod_isn_tbl[aod_isn_hash(&faddr,
			    c->lport, c->fport)], c, link);
			V_aod_isn_n++;
		}
	}
	if (c == NULL) {
		mtx_unlock(&V_aod_isn_mtx);
		return;
	}
	c->last = now;

	if (out) {
		/* a checksum still to be computed does not cover the number */
		sump = (m->m_pkthdr.csum_flags &
		    (v6 ? CSUM_TCP_IPV6 : CSUM_TCP)) != 0 ? NULL : &th->th_sum;
		old = th->th_seq;
		new = htonl(ntohl(old) + c->delta);
		aod_replace((uint8_t *)&th->th_seq, (uint8_t *)&new, 4, sump);
		if (thflags & TH_RST) {
			c->flags |= AOD_C_RST;
		} else {
			/* the stack still sends on it, so it is not over */
			c->flags &= ~AOD_C_RST;
			if (thflags & TH_ACK) {
				c->rcvnxt = th->th_ack;
				if ((c->flags & AOD_C_FIN) != 0 &&
				    th->th_ack == c->fin_in)
					c->flags |= AOD_C_FINACK;
			}
			if (thflags & TH_FIN) {
				c->fin_out = htonl(ntohl(old) + tlen + 1);
				c->flags |= AOD_C_FOUT;
			}
		}
	} else {
		sump = &th->th_sum;
		if (thflags & TH_ACK) {
			old = th->th_ack;
			new = htonl(ntohl(old) - c->delta);
			aod_replace((uint8_t *)&th->th_ack, (uint8_t *)&new, 4,
			    sump);
		}
		if (thflags & TH_RST) {
			/* the stack takes a reset only with this number */
			if (th->th_seq == c->rcvnxt)
				c->flags |= AOD_C_RST;
		} else {
			if (thflags & TH_ACK) {
				c->flags |= AOD_C_ACKED;
				if ((c->flags & AOD_C_FOUT) != 0 &&
				    th->th_ack == c->fin_out)
					c->flags |= AOD_C_FOUTACK;
			}
			if (thflags & TH_FIN) {
				c->fin_in = htonl(ntohl(th->th_seq) + tlen + 1);
				c->flags |= AOD_C_FIN;
			}
		}
		/* SACK blocks name our numbers too (left alone at an odd offset) */
		cp = (uint8_t *)(th + 1);
		end = (uint8_t *)th + thlen;
		while (cp < end) {
			int olen;

			if (*cp == TCPOPT_EOL)
				break;
			if (*cp == TCPOPT_NOP) {
				cp++;
				continue;
			}
			if (cp + 1 >= end || cp[1] < 2 || cp + cp[1] > end)
				break;
			olen = cp[1];
			if (*cp == TCPOPT_SACK && ((cp - (uint8_t *)th) & 1) == 0) {
				uint8_t *bp;

				for (bp = cp + 2; bp + 4 <= cp + olen; bp += 4) {
					memcpy(&old, bp, 4);
					new = htonl(ntohl(old) - c->delta);
					aod_replace(bp, (uint8_t *)&new, 4, sump);
				}
			}
			cp += olen;
		}
	}
	aod_isn_place(c);
	mtx_unlock(&V_aod_isn_mtx);
}

static void
aod_isn_v4(struct mbuf *m, bool out)
{
	struct ip *ip;
	int hlen;

	if (V_aod_isn_tbl == NULL || (V_aod_isn_n == 0 &&
	    !aod_profiles[V_aod_kind].isn_clock) ||
	    m->m_len < (int)sizeof(struct ip))
		return;
	ip = mtod(m, struct ip *);
	hlen = ip->ip_hl << 2;
	if (ip->ip_v != IPVERSION || hlen < (int)sizeof(struct ip) ||
	    ip->ip_p != IPPROTO_TCP ||
	    (ip->ip_off & htons(IP_MF | IP_OFFMASK)) != 0)
		return;
	aod_isn_segment(m, ip, hlen, false, out);
}

static void
aod_isn_v6(struct mbuf *m, bool out)
{
	struct ip6_hdr *ip6;

	if (V_aod_isn_tbl == NULL || (V_aod_isn_n == 0 &&
	    !aod_profiles[V_aod_kind].isn_clock) ||
	    m->m_len < (int)sizeof(struct ip6_hdr))
		return;
	ip6 = mtod(m, struct ip6_hdr *);
	if ((ip6->ip6_vfc & IPV6_VERSION_MASK) != IPV6_VERSION ||
	    ip6->ip6_nxt != IPPROTO_TCP)
		return;
	aod_isn_segment(m, ip6, sizeof(struct ip6_hdr), true, out);
}

/*
 * The IP id Linux gives a datagram without DF and without a connected
 * socket, such as an ICMP echo reply (net/ipv4/route.c, ip_idents_reserve):
 * one counter per bucket chosen by a keyed hash of the addresses and the
 * protocol; when the bucket was last used in an earlier millisecond, the
 * counter first jumps by a random amount below the number of milliseconds
 * that have passed.
 */
static uint16_t
aod_linux_ipid(const struct ip *ip)
{
	uint32_t b, now, old, delta, id;

	b = aod_mix(ip->ip_dst.s_addr ^ ip->ip_src.s_addr ^
	    ((uint32_t)ip->ip_p << 8) ^ V_aod_isn_key[0]) % AOD_IDB;
	now = (uint32_t)sbttoms(sbinuptime());	/* to the millisecond, as jiffies at 1000 Hz */
	delta = 0;
	mtx_lock(&V_aod_isn_mtx);
	old = V_aod_idb_ms[b];
	if (old == 0)
		V_aod_idb_id[b] = arc4random();
	else if (old != now)
		delta = arc4random_uniform(now - old);
	V_aod_idb_ms[b] = now;
	id = V_aod_idb_id[b] + delta;
	V_aod_idb_id[b] = id + 1;
	mtx_unlock(&V_aod_isn_mtx);
	return ((uint16_t)id);
}

static uint16_t
aod_next_ipid(const struct aod_profile *p, bool syn)
{
	u_int stride, id;

	stride = p->ipid_stride;
	if (syn && p->ipid_zero_on_syn) {
		atomic_store_int(&V_aod_ipid, stride);
		return (0);
	}
	do {
		id = atomic_fetchadd_int(&V_aod_ipid, stride);
		if (stride > 1)
			id -= id % stride;
	} while (stride == 1 && (uint16_t)id == 0);	/* 0 means "not set" */
	return ((uint16_t)id);
}

/*
 * TCP options of a SYN or SYN|ACK.
 */
struct aod_opts {
	bool		mss, ws, sack, ts, other;
	uint8_t		mssval[2], wsval, tsval[8];
};

static void
aod_opts_parse(const uint8_t *cp, int len, struct aod_opts *o)
{
	int opt, optlen;

	memset(o, 0, sizeof(*o));
	for (; len > 0; cp += optlen, len -= optlen) {
		opt = cp[0];
		if (opt == TCPOPT_EOL)
			break;
		if (opt == TCPOPT_NOP) {
			optlen = 1;
			continue;
		}
		if (len < 2 || (optlen = cp[1]) < 2 || optlen > len) {
			o->other = true;
			break;
		}
		if (opt == TCPOPT_MAXSEG && optlen == TCPOLEN_MAXSEG) {
			o->mss = true;
			memcpy(o->mssval, cp + 2, 2);
		} else if (opt == TCPOPT_WINDOW && optlen == TCPOLEN_WINDOW) {
			o->ws = true;
			o->wsval = cp[2];
		} else if (opt == TCPOPT_SACK_PERMITTED &&
		    optlen == TCPOLEN_SACK_PERMITTED) {
			o->sack = true;
		} else if (opt == TCPOPT_TIMESTAMP &&
		    optlen == TCPOLEN_TIMESTAMP) {
			o->ts = true;
			memcpy(o->tsval, cp + 2, 8);
		} else
			o->other = true;
	}
}

/* Returns the length written.  buf holds TCP_MAXOLEN bytes. */
static int
aod_opts_emit(int order, const struct aod_opts *o, uint8_t *buf)
{
	uint8_t *cp = buf;
	int pass;

	*cp++ = TCPOPT_MAXSEG;
	*cp++ = TCPOLEN_MAXSEG;
	memcpy(cp, o->mssval, 2);
	cp += 2;
	/* Windows puts the window scale first, Linux puts it last */
	for (pass = 0; pass < 2; pass++) {
		if ((pass == 0) == (order == AOD_OPT_WINDOWS)) {
			if (o->ws) {
				*cp++ = TCPOPT_NOP;
				*cp++ = TCPOPT_WINDOW;
				*cp++ = TCPOLEN_WINDOW;
				*cp++ = o->wsval;
			}
			continue;
		}
		if (o->sack && o->ts) {
			*cp++ = TCPOPT_SACK_PERMITTED;
			*cp++ = TCPOLEN_SACK_PERMITTED;
		} else if (o->sack || o->ts) {
			*cp++ = TCPOPT_NOP;
			*cp++ = TCPOPT_NOP;
		}
		if (o->ts) {
			*cp++ = TCPOPT_TIMESTAMP;
			*cp++ = TCPOLEN_TIMESTAMP;
			memcpy(cp, o->tsval, 8);
			cp += 8;
		} else if (o->sack) {
			*cp++ = TCPOPT_SACK_PERMITTED;
			*cp++ = TCPOLEN_SACK_PERMITTED;
		}
	}
	return (cp - buf);
}

/*
 * Outbound TCP.  The TCP checksum is either still pending (CSUM_TCP set,
 * th_sum holds the pseudo header sum only, which covers neither the
 * header fields nor the options) or already final, in which case it is
 * fixed up.
 */
static void
aod_out_tcp(const struct aod_profile *p, struct mbuf *m, void *iph,
    int hlen, bool v6)
{
	struct ip *ip = v6 ? NULL : iph;
	struct ip6_hdr *ip6 = v6 ? iph : NULL;
	int newlen, tcplen;
	struct aod_opts o;
	struct tcphdr *th;
	uint8_t buf[TCP_MAXOLEN], *optp;
	uint16_t *sump, win, new16;
	uint32_t ack;
	uint8_t thflags;
	int optlen;

	if (m->m_len < hlen + (int)sizeof(struct tcphdr))
		return;
	th = (struct tcphdr *)((char *)iph + hlen);
	thflags = tcp_get_flags(th) & (TH_SYN | TH_ACK | TH_FIN | TH_RST);
	sump = (m->m_pkthdr.csum_flags & (v6 ? CSUM_TCP_IPV6 : CSUM_TCP)) != 0 ?
	    NULL : &th->th_sum;

	if (!v6) {
		if (p->set_df == AOD_DF_ON)
			ip->ip_off |= htons(IP_DF);
		else if (p->set_df == AOD_DF_OFF)
			ip->ip_off &= ~htons(IP_DF);
	}

	/* T4 and T6 of nmap: Windows leaves something in the ack field */
	if (p->rst_ack_other && thflags == TH_RST && th->th_ack == 0) {
		if (v6 && p->rst_ack_seq6)
			ack = th->th_seq;
		else
			ack = arc4random() | htonl(0x00010000);
		aod_replace((uint8_t *)&th->th_ack, (uint8_t *)&ack, 4, sump);
	}

	if ((thflags & TH_SYN) == 0 || (thflags & (TH_FIN | TH_RST)) != 0)
		return;

	memset(&o, 0, sizeof(o));
	optlen = (th->th_off << 2) - (int)sizeof(struct tcphdr);
	optp = (uint8_t *)(th + 1);
	if (optlen > 0 && optlen <= TCP_MAXOLEN &&
	    m->m_len >= hlen + (th->th_off << 2)) {
		aod_opts_parse(optp, optlen, &o);
		if (p->opt_order != AOD_OPT_LEAVE && o.mss && !o.other) {
			/* a smaller shift only makes the peer see less room */
			if (o.ws && p->wscale != 0 && p->wscale < o.wsval)
				o.wsval = p->wscale;
			/* our own SYN goes out without the timestamp */
			if (p->strip_ts && (thflags & TH_ACK) == 0)
				o.ts = false;
			memset(buf, 0, sizeof(buf));
			newlen = aod_opts_emit(p->opt_order, &o, buf);
			tcplen = (int)sizeof(struct tcphdr) + optlen;
			if (newlen == optlen)
				aod_replace(optp, buf, optlen, sump);
			else if (newlen < optlen && (newlen & 3) == 0 &&
			    sump == NULL && m->m_next == NULL &&
			    m->m_len == hlen + tcplen &&
			    (v6 ? ntohs(ip6->ip6_plen) == tcplen :
			    ntohs(ip->ip_len) == hlen + tcplen)) {
				/*
				 * Shorter options on a segment without data:
				 * cut the tail.  The checksum is still
				 * pending, so only the pseudo header sum has
				 * to follow the new length.
				 */
				memcpy(optp, buf, newlen);
				tcplen = (int)sizeof(struct tcphdr) + newlen;
				th->th_off = tcplen >> 2;
				m->m_len = m->m_pkthdr.len = hlen + tcplen;
				if (v6) {
					ip6->ip6_plen = htons(tcplen);
					th->th_sum = in6_cksum_pseudo(ip6,
					    tcplen, IPPROTO_TCP, 0);
				} else {
					ip->ip_len = htons(hlen + tcplen);
					th->th_sum = in_pseudo(ip->ip_src.s_addr,
					    ip->ip_dst.s_addr,
					    htons(IPPROTO_TCP + tcplen));
				}
			}
		}
	}

	if ((thflags & TH_ACK) == 0)
		win = (v6 && p->syn_win6 != 0) ? p->syn_win6 : p->syn_win;
	else if (v6 && p->synack_win6[o.ts][o.ws] != 0)
		win = p->synack_win6[o.ts][o.ws];
	else
		win = p->synack_win[o.ts][o.ws];
	if (win != 0) {
		new16 = htons(win);
		aod_replace((uint8_t *)&th->th_win, (uint8_t *)&new16, 2,
		    sump);
	}
}

static void
aod_out_icmp(const struct aod_profile *p, struct mbuf *m, struct ip *ip,
    int hlen)
{
	struct icmp *icp;
	uint16_t old, new;

	if (!p->echo_code0 || m->m_len < hlen + ICMP_MINLEN)
		return;
	icp = (struct icmp *)((char *)ip + hlen);
	if (icp->icmp_type != ICMP_ECHOREPLY || icp->icmp_code == 0)
		return;
	memcpy(&old, icp, 2);
	icp->icmp_code = 0;
	memcpy(&new, icp, 2);
	icp->icmp_cksum = aod_cksum_fixup(icp->icmp_cksum, old, new);
}

/*
 * Outbound hook.  ip_output() computes the IP header checksum after the
 * pfil hooks have run, so IP header fields can be changed freely here.
 */
static pfil_return_t
aod_check_out(struct mbuf **mp, struct ifnet *ifp __unused, int flags,
    void *ruleset __unused, struct inpcb *inp __unused)
{
	const struct aod_profile *p;
	struct mbuf *m;
	struct ip *ip;
	uint16_t thflags;
	uint8_t ttl;
	bool syn, setid;
	int kind, hlen;

	if ((flags & PFIL_FWD) == 0)
		aod_isn_v4(*mp, true);
	kind = V_aod_kind;
	if (kind <= AOD_EMU_FREEBSD || kind > AOD_EMU_MAX)
		return (PFIL_PASS);
	if (flags & PFIL_FWD)		/* local packets only */
		return (PFIL_PASS);
	p = &aod_profiles[kind];

	m = *mp;
	if (m->m_len < (int)sizeof(struct ip) || !M_WRITABLE(m))
		return (PFIL_PASS);
	ip = mtod(m, struct ip *);
	hlen = ip->ip_hl << 2;
	if (ip->ip_v != IPVERSION || hlen < (int)sizeof(struct ip) ||
	    m->m_len < hlen)
		return (PFIL_PASS);
	/* leave fragments and TSO bursts alone */
	if ((ip->ip_off & htons(IP_MF | IP_OFFMASK)) != 0 ||
	    (m->m_pkthdr.csum_flags & CSUM_TSO) != 0)
		return (PFIL_PASS);

	/* TTL: only when the sender left the system default */
	ttl = ip->ip_p == IPPROTO_ICMP ? p->icmp_ttl : p->ttl;
	if (ttl != 0 && ip->ip_ttl == V_ip_defttl)
		ip->ip_ttl = ttl;

	syn = false;
	setid = p->ipid_stride != 0 && !p->ipid_tcp_only;
	if (ip->ip_p == IPPROTO_TCP) {
		aod_out_tcp(p, m, ip, hlen, false);
		if (m->m_len >= hlen + (int)sizeof(struct tcphdr)) {
			thflags = tcp_get_flags((struct tcphdr *)((char *)ip +
			    hlen));
			syn = (thflags & TH_SYN) != 0;
			if (p->ipid_tcp_only)
				setid = (thflags & TH_RST) == 0 &&
				    (thflags & (TH_SYN | TH_ACK)) !=
				    (TH_SYN | TH_ACK);
		}
	} else if (ip->ip_p == IPPROTO_ICMP)
		aod_out_icmp(p, m, ip, hlen);

	if (setid)
		ip->ip_id = htons(aod_next_ipid(p, syn));
	else if (p->ipid_jitter && ip->ip_p != IPPROTO_TCP &&
	    (ip->ip_off & htons(IP_DF)) == 0)
		ip->ip_id = htons(aod_linux_ipid(ip));

	return (PFIL_PASS);
}

/*
 * Send a bare TCP segment back to the sender of (oip, oth).
 * seq and ack are in network byte order.
 */
static void
aod_tcp_reply(const struct ip *oip, const struct tcphdr *oth, uint32_t seq,
    uint32_t ack, uint8_t thflags)
{
	struct mbuf *m;
	struct ip *ip;
	struct tcphdr *th;
	int len;

	len = sizeof(struct ip) + sizeof(struct tcphdr);
	m = m_gethdr(M_NOWAIT, MT_DATA);
	if (m == NULL)
		return;
	m->m_data += max_linkhdr;
	m->m_len = m->m_pkthdr.len = len;
	ip = mtod(m, struct ip *);
	memset(ip, 0, len);
	ip->ip_v = IPVERSION;
	ip->ip_hl = sizeof(struct ip) >> 2;
	ip->ip_len = htons(len);
	ip->ip_off = htons(IP_DF);
	ip->ip_ttl = V_ip_defttl;
	ip->ip_p = IPPROTO_TCP;
	ip->ip_src = oip->ip_dst;
	ip->ip_dst = oip->ip_src;
	th = (struct tcphdr *)(ip + 1);
	th->th_sport = oth->th_dport;
	th->th_dport = oth->th_sport;
	th->th_seq = seq;
	th->th_ack = ack;
	th->th_off = sizeof(struct tcphdr) >> 2;
	tcp_set_flags(th, thflags);
	th->th_sum = in_pseudo(ip->ip_src.s_addr, ip->ip_dst.s_addr,
	    htons(IPPROTO_TCP + sizeof(struct tcphdr)));
	m->m_pkthdr.csum_flags = CSUM_TCP;
	m->m_pkthdr.csum_data = offsetof(struct tcphdr, th_sum);
	aod_tag_own(m);
	(void)ip_output(m, NULL, NULL, 0, NULL, NULL);
}

/* Overwrite the timestamp option of an inbound segment with NOPs. */
static void
aod_in_strip_ts(struct mbuf *m, struct tcphdr *th, int hlen)
{
	static const uint8_t nops[TCPOLEN_TIMESTAMP] = {
		TCPOPT_NOP, TCPOPT_NOP, TCPOPT_NOP, TCPOPT_NOP, TCPOPT_NOP,
		TCPOPT_NOP, TCPOPT_NOP, TCPOPT_NOP, TCPOPT_NOP, TCPOPT_NOP
	};
	uint8_t buf[TCP_MAXOLEN], *cp;
	int len, optlen, i;

	len = (th->th_off << 2) - (int)sizeof(struct tcphdr);
	if (len <= 0 || len > TCP_MAXOLEN || m->m_len < hlen + (th->th_off << 2))
		return;
	cp = (uint8_t *)(th + 1);
	memcpy(buf, cp, len);
	for (i = 0; i < len; i += optlen) {
		if (buf[i] == TCPOPT_EOL)
			break;
		if (buf[i] == TCPOPT_NOP) {
			optlen = 1;
			continue;
		}
		if (i + 1 >= len || (optlen = buf[i + 1]) < 2 ||
		    i + optlen > len)
			return;
		if (buf[i] == TCPOPT_TIMESTAMP && optlen == TCPOLEN_TIMESTAMP)
			memcpy(buf + i, nops, TCPOLEN_TIMESTAMP);
	}
	aod_replace(cp, buf, len, &th->th_sum);
}

/*
 * Inbound hook.  The packet still carries the checksum from the wire.
 */
static pfil_return_t
aod_check_in(struct mbuf **mp, struct ifnet *ifp __unused,
    int flags __unused, void *ruleset __unused, struct inpcb *inp __unused)
{
	const struct aod_profile *p;
	struct mbuf *m;
	struct ip *ip;
	struct tcphdr *th;
	uint16_t old, new;
	uint8_t thflags;
	int kind, hlen;

	aod_isn_v4(*mp, false);
	kind = V_aod_kind;
	if (kind <= AOD_EMU_FREEBSD || kind > AOD_EMU_MAX)
		return (PFIL_PASS);
	p = &aod_profiles[kind];

	m = *mp;
	if (m->m_len < (int)sizeof(struct ip))
		return (PFIL_PASS);
	ip = mtod(m, struct ip *);
	hlen = ip->ip_hl << 2;
	if (ip->ip_v != IPVERSION || ip->ip_p != IPPROTO_TCP ||
	    hlen < (int)sizeof(struct ip) ||
	    (ip->ip_off & htons(IP_MF | IP_OFFMASK)) != 0 ||
	    m->m_len < hlen + (int)sizeof(struct tcphdr))
		return (PFIL_PASS);
	/* only what is addressed to this host */
	if (m->m_flags & (M_BCAST | M_MCAST) ||
	    !in_localip(ip->ip_dst))
		return (PFIL_PASS);
	th = (struct tcphdr *)((char *)ip + hlen);
	thflags = tcp_get_flags(th) & 0xff;

	if ((thflags & (TH_SYN | TH_FIN | TH_RST | TH_ACK | TH_PUSH |
	    TH_URG)) == 0 && p->null_reply != AOD_NULL_LEAVE) {
		aod_tcp_reply(ip, th,
		    p->null_reply == AOD_NULL_RSTACK_SEQ ? th->th_ack : 0,
		    th->th_seq, TH_RST | TH_ACK);
		goto drop;
	}

	/*
	 * FIN, PSH or URG with none of SYN, RST and ACK: some stacks reset
	 * these even on a listening port, which makes FIN and Xmas scans
	 * report every port as closed.
	 */
	if (p->rst_noack && (thflags & (TH_SYN | TH_RST | TH_ACK)) == 0) {
		int tlen;

		tlen = (int)ntohs(ip->ip_len) - hlen - (th->th_off << 2);
		if (tlen < 0)
			tlen = 0;
		if (thflags & TH_FIN)
			tlen++;
		aod_tcp_reply(ip, th, 0, htonl(ntohl(th->th_seq) + tlen),
		    TH_RST | TH_ACK);
		goto drop;
	}

	if ((thflags & (TH_SYN | TH_FIN | TH_RST | TH_ACK)) ==
	    (TH_SYN | TH_FIN)) {
		if (p->synfin_reply == AOD_SYNFIN_RSTACK)
			aod_tcp_reply(ip, th, 0,
			    htonl(ntohl(th->th_seq) + 2), TH_RST | TH_ACK);
		if (p->synfin_reply != AOD_SYNFIN_LEAVE)
			goto drop;
	}

	/* hide the ECN request so that the kernel never agrees to it */
	if (p->no_ecn && (thflags & (TH_SYN | TH_ACK | TH_RST)) == TH_SYN &&
	    (thflags & (TH_ECE | TH_CWR)) != 0 && M_WRITABLE(m)) {
		memcpy(&old, (char *)th + 12, 2);
		tcp_set_flags(th, tcp_get_flags(th) & ~(TH_ECE | TH_CWR));
		memcpy(&new, (char *)th + 12, 2);
		th->th_sum = aod_cksum_fixup(th->th_sum, old, new);
	}

	/* blank the timestamp offer so that the kernel never uses it */
	if (p->refuse_ts && (thflags & (TH_SYN | TH_ACK | TH_RST)) == TH_SYN &&
	    M_WRITABLE(m))
		aod_in_strip_ts(m, th, hlen);
	return (PFIL_PASS);

drop:
	m_freem(m);
	*mp = NULL;
	return (PFIL_DROPPED);
}


/*
 * IPv6.  Only packets whose TCP header follows the IPv6 header directly are
 * touched.  Neighbor discovery leaves with hop limit 255 and is therefore
 * never changed by the hop limit rule below.
 */
/*
 * Windows answers a neighbor solicitation that carries no link-layer
 * address with the override flag set and its own address attached.
 * FreeBSD sends neither in that case.  The checksum is final here.
 */
static void
aod_out6_na(struct mbuf *m, struct ifnet *ifp)
{
	struct ip6_hdr *ip6;
	struct nd_neighbor_advert *na;
	uint8_t opt[8];
	int len;

	len = sizeof(*ip6) + sizeof(*na);
	if (ifp == NULL || if_getaddrlen(ifp) != ETHER_ADDR_LEN ||
	    m->m_pkthdr.len != len || m->m_len < len)
		return;
	na = (struct nd_neighbor_advert *)(mtod(m, struct ip6_hdr *) + 1);
	if (na->nd_na_type != ND_NEIGHBOR_ADVERT ||
	    (na->nd_na_flags_reserved & ND_NA_FLAG_SOLICITED) == 0)
		return;
	opt[0] = ND_OPT_TARGET_LINKADDR;
	opt[1] = 1;
	memcpy(opt + 2, if_getlladdr(ifp), ETHER_ADDR_LEN);
	if (m_append(m, sizeof(opt), opt) == 0)
		return;
	ip6 = mtod(m, struct ip6_hdr *);
	na = (struct nd_neighbor_advert *)(ip6 + 1);
	na->nd_na_flags_reserved |= ND_NA_FLAG_OVERRIDE;
	ip6->ip6_plen = htons(sizeof(*na) + sizeof(opt));
	na->nd_na_cksum = 0;
	na->nd_na_cksum = in6_cksum(m, IPPROTO_ICMPV6, sizeof(*ip6),
	    sizeof(*na) + sizeof(opt));
}

/*
 * A parameter problem message for an unrecognized next header: FreeBSD
 * points at the next header field that named it; our Windows 11 guest
 * answered nmap's extension header probe with pointer 40, the first byte
 * after the IPv6 header.
 */
static void
aod_out6_paramprob(const struct aod_profile *p, struct mbuf *m)
{
	struct icmp6_hdr *icmp6;
	uint32_t ptr;

	if (m->m_len < (int)(sizeof(struct ip6_hdr) + sizeof(*icmp6)))
		return;
	icmp6 = (struct icmp6_hdr *)(mtod(m, struct ip6_hdr *) + 1);
	if (icmp6->icmp6_type != ICMP6_PARAM_PROB ||
	    icmp6->icmp6_code != ICMP6_PARAMPROB_NEXTHEADER)
		return;
	ptr = htonl(p->pp_nexthdr);
	aod_replace((uint8_t *)&icmp6->icmp6_pptr, (uint8_t *)&ptr, 4,
	    &icmp6->icmp6_cksum);
}

/*
 * FreeBSD drops an echo request whose code is not 0.  Windows answers it
 * with code 0, so the request is put right before the kernel sees it.
 * One hop-by-hop header in front is followed, as nmap sends it.
 */
static void
aod_in6_echo(struct mbuf *m)
{
	struct ip6_hdr *ip6;
	struct ip6_hbh *hbh;
	struct icmp6_hdr *icmp6;
	uint8_t fixed[2];
	int nxt, off;

	ip6 = mtod(m, struct ip6_hdr *);
	nxt = ip6->ip6_nxt;
	off = sizeof(*ip6);
	if (nxt == IPPROTO_HOPOPTS) {
		if (m->m_len < off + (int)sizeof(*hbh))
			return;
		hbh = (struct ip6_hbh *)((char *)ip6 + off);
		nxt = hbh->ip6h_nxt;
		off += (hbh->ip6h_len + 1) << 3;
	}
	if (nxt != IPPROTO_ICMPV6 || m->m_len < off + (int)sizeof(*icmp6) ||
	    !M_WRITABLE(m))
		return;
	icmp6 = (struct icmp6_hdr *)((char *)ip6 + off);
	if (icmp6->icmp6_type != ICMP6_ECHO_REQUEST || icmp6->icmp6_code == 0)
		return;
	fixed[0] = ICMP6_ECHO_REQUEST;
	fixed[1] = 0;
	aod_replace((uint8_t *)icmp6, fixed, 2, &icmp6->icmp6_cksum);
}

/*
 * FreeBSD drops an echo request whose code is not 0.  Linux answers it and
 * repeats the code, so the reply is built here and the request dropped.
 * One hop-by-hop header in front is followed, as nmap sends it; the reply
 * has none.  Returns true when the request was answered.
 */
static bool
aod_in6_echo_reply(struct mbuf *m, struct ifnet *ifp)
{
	struct ip6_hdr *ip6, *nip6;
	struct ip6_hbh *hbh;
	struct icmp6_hdr *icmp6, *nicmp6;
	struct mbuf *n;
	int nxt, off, len;

	ip6 = mtod(m, struct ip6_hdr *);
	nxt = ip6->ip6_nxt;
	off = sizeof(*ip6);
	if (nxt == IPPROTO_HOPOPTS) {
		if (m->m_len < off + (int)sizeof(*hbh))
			return (false);
		hbh = (struct ip6_hbh *)((char *)ip6 + off);
		nxt = hbh->ip6h_nxt;
		off += (hbh->ip6h_len + 1) << 3;
	}
	if (nxt != IPPROTO_ICMPV6 || m->m_len < off + (int)sizeof(*icmp6))
		return (false);
	icmp6 = (struct icmp6_hdr *)((char *)ip6 + off);
	if (icmp6->icmp6_type != ICMP6_ECHO_REQUEST || icmp6->icmp6_code == 0)
		return (false);
	len = m->m_pkthdr.len - off;
	if (len < (int)sizeof(*icmp6) ||
	    len > MCLBYTES - (int)max_linkhdr - (int)sizeof(*nip6))
		return (false);
	n = m_getcl(M_NOWAIT, MT_DATA, M_PKTHDR);
	if (n == NULL)
		return (false);
	n->m_data += max_linkhdr;
	n->m_len = n->m_pkthdr.len = sizeof(*nip6) + len;
	nip6 = mtod(n, struct ip6_hdr *);
	memset(nip6, 0, sizeof(*nip6));
	nip6->ip6_vfc = IPV6_VERSION;
	nip6->ip6_plen = htons(len);
	nip6->ip6_nxt = IPPROTO_ICMPV6;
	nip6->ip6_hlim = V_ip6_defhlim;
	nip6->ip6_src = ip6->ip6_dst;
	nip6->ip6_dst = ip6->ip6_src;
	if (ifp != NULL && (in6_setscope(&nip6->ip6_src, ifp, NULL) != 0 ||
	    in6_setscope(&nip6->ip6_dst, ifp, NULL) != 0)) {
		m_freem(n);
		return (false);
	}
	nicmp6 = (struct icmp6_hdr *)(nip6 + 1);
	m_copydata(m, off, len, (caddr_t)nicmp6);
	nicmp6->icmp6_type = ICMP6_ECHO_REPLY;
	nicmp6->icmp6_cksum = 0;
	nicmp6->icmp6_cksum = in6_cksum(n, IPPROTO_ICMPV6, sizeof(*nip6), len);
	(void)ip6_output(n, NULL, NULL, 0, NULL, NULL, NULL);
	return (true);
}

/*
 * Linux gives its TCP segments, ICMPv6 errors and echo replies a flow
 * label; FreeBSD sends resets and ICMPv6 errors with label 0.  A label is
 * put in from a keyed hash of the addresses.
 */
static void
aod_out6_flow(struct mbuf *m, struct ip6_hdr *ip6)
{
	struct icmp6_hdr *icmp6;
	uint32_t h;

	if ((ip6->ip6_flow & IPV6_FLOWLABEL_MASK) != 0)
		return;
	if (ip6->ip6_nxt == IPPROTO_ICMPV6) {
		if (m->m_len < (int)(sizeof(*ip6) + sizeof(*icmp6)))
			return;
		icmp6 = (struct icmp6_hdr *)(ip6 + 1);
		if (icmp6->icmp6_type >= 128 &&
		    icmp6->icmp6_type != ICMP6_ECHO_REPLY)
			return;
		h = icmp6->icmp6_type;
	} else if (ip6->ip6_nxt == IPPROTO_TCP) {
		if (m->m_len < (int)(sizeof(*ip6) + 4))
			return;
		memcpy(&h, ip6 + 1, 4);		/* the two ports */
	} else
		return;
	h = aod_mix(h ^ V_aod_isn_key[0]);
	h = aod_mix(h ^ ip6->ip6_src.s6_addr32[2] ^ ip6->ip6_src.s6_addr32[3]);
	h = aod_mix(h ^ ip6->ip6_dst.s6_addr32[2] ^ ip6->ip6_dst.s6_addr32[3] ^
	    V_aod_isn_key[1]);
	h &= 0xfffff;
	if (h == 0)
		h = 1;
	ip6->ip6_flow |= htonl(h) & IPV6_FLOWLABEL_MASK;
}

static pfil_return_t
aod_check_out6(struct mbuf **mp, struct ifnet *ifp, int flags,
    void *ruleset __unused, struct inpcb *inp __unused)
{
	const struct aod_profile *p;
	struct mbuf *m;
	struct ip6_hdr *ip6;
	uint8_t hlim;
	int kind;

	if ((flags & PFIL_FWD) == 0)
		aod_isn_v6(*mp, true);
	kind = V_aod_kind;
	if (kind <= AOD_EMU_FREEBSD || kind > AOD_EMU_MAX)
		return (PFIL_PASS);
	if (flags & PFIL_FWD)		/* local packets only */
		return (PFIL_PASS);
	p = &aod_profiles[kind];

	m = *mp;
	if (m->m_len < (int)sizeof(struct ip6_hdr) || !M_WRITABLE(m))
		return (PFIL_PASS);
	ip6 = mtod(m, struct ip6_hdr *);
	if ((ip6->ip6_vfc & IPV6_VERSION_MASK) != IPV6_VERSION ||
	    (m->m_pkthdr.csum_flags & CSUM_TSO) != 0)
		return (PFIL_PASS);

	hlim = ip6->ip6_nxt == IPPROTO_ICMPV6 ? p->icmp_ttl : p->ttl;
	if (hlim != 0 && ip6->ip6_hlim == V_ip6_defhlim)
		ip6->ip6_hlim = hlim;

	if (p->flow6)
		aod_out6_flow(m, ip6);

	if (ip6->ip6_nxt == IPPROTO_TCP)
		aod_out_tcp(p, m, ip6, sizeof(struct ip6_hdr), true);
	else if (ip6->ip6_nxt == IPPROTO_ICMPV6) {
		if (p->na_lladdr)
			aod_out6_na(m, ifp);
		if (p->pp_nexthdr != 0)
			aod_out6_paramprob(p, m);
	}
	return (PFIL_PASS);
}

/* As aod_tcp_reply(), for IPv6.  ifp gives link-local addresses their zone. */
static void
aod_tcp_reply6(const struct ip6_hdr *oip6, const struct tcphdr *oth,
    struct ifnet *ifp, uint32_t seq, uint32_t ack, uint8_t thflags)
{
	struct mbuf *m;
	struct ip6_hdr *ip6;
	struct tcphdr *th;
	int len;

	len = sizeof(struct ip6_hdr) + sizeof(struct tcphdr);
	m = m_gethdr(M_NOWAIT, MT_DATA);
	if (m == NULL)
		return;
	m->m_data += max_linkhdr;
	m->m_len = m->m_pkthdr.len = len;
	ip6 = mtod(m, struct ip6_hdr *);
	memset(ip6, 0, len);
	ip6->ip6_vfc = IPV6_VERSION;
	ip6->ip6_plen = htons(sizeof(struct tcphdr));
	ip6->ip6_nxt = IPPROTO_TCP;
	ip6->ip6_hlim = V_ip6_defhlim;
	ip6->ip6_src = oip6->ip6_dst;
	ip6->ip6_dst = oip6->ip6_src;
	if (ifp != NULL && (in6_setscope(&ip6->ip6_src, ifp, NULL) != 0 ||
	    in6_setscope(&ip6->ip6_dst, ifp, NULL) != 0)) {
		m_freem(m);
		return;
	}
	th = (struct tcphdr *)(ip6 + 1);
	th->th_sport = oth->th_dport;
	th->th_dport = oth->th_sport;
	th->th_seq = seq;
	th->th_ack = ack;
	th->th_off = sizeof(struct tcphdr) >> 2;
	tcp_set_flags(th, thflags);
	th->th_sum = in6_cksum_pseudo(ip6, sizeof(struct tcphdr),
	    IPPROTO_TCP, 0);
	m->m_pkthdr.csum_flags = CSUM_TCP_IPV6;
	m->m_pkthdr.csum_data = offsetof(struct tcphdr, th_sum);
	aod_tag_own(m);
	(void)ip6_output(m, NULL, NULL, 0, NULL, NULL, NULL);
}

static pfil_return_t
aod_check_in6(struct mbuf **mp, struct ifnet *ifp, int flags __unused,
    void *ruleset __unused, struct inpcb *inp __unused)
{
	const struct aod_profile *p;
	struct mbuf *m;
	struct ip6_hdr *ip6;
	struct tcphdr *th;
	struct in6_addr dst;
	uint16_t old, new;
	uint8_t thflags;
	int kind, hlen;

	aod_isn_v6(*mp, false);
	kind = V_aod_kind;
	if (kind <= AOD_EMU_FREEBSD || kind > AOD_EMU_MAX)
		return (PFIL_PASS);
	p = &aod_profiles[kind];

	m = *mp;
	hlen = sizeof(struct ip6_hdr);
	if (m->m_len < hlen)
		return (PFIL_PASS);
	ip6 = mtod(m, struct ip6_hdr *);
	if ((ip6->ip6_vfc & IPV6_VERSION_MASK) != IPV6_VERSION)
		return (PFIL_PASS);
	/* only what is addressed to this host */
	if (m->m_flags & (M_BCAST | M_MCAST) ||
	    IN6_IS_ADDR_MULTICAST(&ip6->ip6_dst))
		return (PFIL_PASS);
	dst = ip6->ip6_dst;
	if (ifp == NULL || in6_setscope(&dst, ifp, NULL) != 0 ||
	    !in6_localip(&dst))
		return (PFIL_PASS);
	if (ip6->ip6_nxt != IPPROTO_TCP) {
		if (p->echo_code0)
			aod_in6_echo(m);
		else if (p->echo_code6 && aod_in6_echo_reply(m, ifp))
			goto drop;
		return (PFIL_PASS);
	}
	if (m->m_len < hlen + (int)sizeof(struct tcphdr))
		return (PFIL_PASS);
	th = (struct tcphdr *)((char *)ip6 + hlen);
	thflags = tcp_get_flags(th) & 0xff;

	if ((thflags & (TH_SYN | TH_FIN | TH_RST | TH_ACK | TH_PUSH |
	    TH_URG)) == 0 && p->null_reply != AOD_NULL_LEAVE) {
		aod_tcp_reply6(ip6, th, ifp,
		    p->null_reply == AOD_NULL_RSTACK_SEQ ? th->th_ack : 0,
		    th->th_seq, TH_RST | TH_ACK);
		goto drop;
	}

	if (p->rst_noack && (thflags & (TH_SYN | TH_RST | TH_ACK)) == 0) {
		int tlen;

		tlen = (int)ntohs(ip6->ip6_plen) - (th->th_off << 2);
		if (tlen < 0)
			tlen = 0;
		if (thflags & TH_FIN)
			tlen++;
		aod_tcp_reply6(ip6, th, ifp, 0,
		    htonl(ntohl(th->th_seq) + tlen), TH_RST | TH_ACK);
		goto drop;
	}

	if ((thflags & (TH_SYN | TH_FIN | TH_RST | TH_ACK)) ==
	    (TH_SYN | TH_FIN)) {
		if (p->synfin_reply == AOD_SYNFIN_RSTACK)
			aod_tcp_reply6(ip6, th, ifp, 0,
			    htonl(ntohl(th->th_seq) + 2), TH_RST | TH_ACK);
		if (p->synfin_reply != AOD_SYNFIN_LEAVE)
			goto drop;
	}

	if (p->no_ecn && (thflags & (TH_SYN | TH_ACK | TH_RST)) == TH_SYN &&
	    (thflags & (TH_ECE | TH_CWR)) != 0 && M_WRITABLE(m)) {
		memcpy(&old, (char *)th + 12, 2);
		tcp_set_flags(th, tcp_get_flags(th) & ~(TH_ECE | TH_CWR));
		memcpy(&new, (char *)th + 12, 2);
		th->th_sum = aod_cksum_fixup(th->th_sum, old, new);
	}

	if (p->refuse_ts && (thflags & (TH_SYN | TH_ACK | TH_RST)) == TH_SYN &&
	    M_WRITABLE(m))
		aod_in_strip_ts(m, th, hlen);
	return (PFIL_PASS);

drop:
	m_freem(m);
	*mp = NULL;
	return (PFIL_DROPPED);
}

static int
aod_hook_one(pfil_hook_t *hookp, pfil_mbuf_chk_t fn, int dir,
    const char *name, bool v6)
{
	struct pfil_hook_args pha = {
		.pa_version = PFIL_VERSION,
		.pa_modname = "aod",
		.pa_type = v6 ? PFIL_TYPE_IP6 : PFIL_TYPE_IP4,
		.pa_mbuf_chk = fn,
		.pa_flags = dir,
		.pa_rulname = name,
	};
	struct pfil_link_args pla = {
		.pa_version = PFIL_VERSION,
		.pa_flags = dir | PFIL_HEADPTR | PFIL_HOOKPTR,
	};
	int error;

	*hookp = pfil_add_hook(&pha);
	pla.pa_head = v6 ? V_inet6_pfil_head : V_inet_pfil_head;
	pla.pa_hook = *hookp;
	error = pfil_link(&pla);
	if (error != 0) {
		pfil_remove_hook(*hookp);
		*hookp = NULL;
	}
	return (error);
}

/* Runs for every vnet: at load for those that exist, later for new ones. */
static void
aod_vnet_init(const void *unused __unused)
{
	int error, i;

	atomic_store_int(&V_aod_ipid, arc4random());
	mtx_init(&V_aod_isn_mtx, "aod_isn", NULL, MTX_DEF);
	V_aod_isn_tbl = malloc(sizeof(struct aod_connhead) * AOD_ISN_HASH,
	    M_AODISN, M_WAITOK);
	for (i = 0; i < AOD_ISN_HASH; i++)
		LIST_INIT(&V_aod_isn_tbl[i]);
	for (i = 0; i < 3; i++)
		TAILQ_INIT(&V_aod_isn_q[i]);
	V_aod_isn_key[0] = arc4random();
	V_aod_isn_key[1] = arc4random();
	error = aod_hook_one(&V_aod_out_hook, aod_check_out, PFIL_OUT,
	    "default-out", false);
	if (error == 0)
		error = aod_hook_one(&V_aod_in_hook, aod_check_in, PFIL_IN,
		    "default-in", false);
	if (error == 0)
		error = aod_hook_one(&V_aod_out6_hook, aod_check_out6, PFIL_OUT,
		    "default-out6", true);
	if (error == 0)
		error = aod_hook_one(&V_aod_in6_hook, aod_check_in6, PFIL_IN,
		    "default-in6", true);
	if (error != 0)
		printf("aod: cannot hook this network stack, error %d\n",
		    error);
}
VNET_SYSINIT(aod_vnet_init, SI_SUB_PROTO_FIREWALL, SI_ORDER_ANY,
    aod_vnet_init, NULL);

/* Runs for every vnet: when it goes away, and for all of them at unload. */
static void
aod_vnet_uninit(const void *unused __unused)
{

	V_aod_kind = AOD_EMU_OFF;
	aod_apply_ts(&aod_profiles[AOD_EMU_OFF]);
	if (V_aod_in_hook != NULL)
		pfil_remove_hook(V_aod_in_hook);
	if (V_aod_out_hook != NULL)
		pfil_remove_hook(V_aod_out_hook);
	if (V_aod_in6_hook != NULL)
		pfil_remove_hook(V_aod_in6_hook);
	if (V_aod_out6_hook != NULL)
		pfil_remove_hook(V_aod_out6_hook);
	V_aod_in_hook = V_aod_out_hook = NULL;
	V_aod_in6_hook = V_aod_out6_hook = NULL;
	/* let packets still inside the hooks finish before the code goes away */
	NET_EPOCH_WAIT();
	if (V_aod_isn_tbl != NULL) {
		struct aod_conn *c;
		int i;

		for (i = 0; i < AOD_ISN_HASH; i++) {
			while ((c = LIST_FIRST(&V_aod_isn_tbl[i])) != NULL) {
				LIST_REMOVE(c, link);
				free(c, M_AODISN);
			}
		}
		free(V_aod_isn_tbl, M_AODISN);
		V_aod_isn_tbl = NULL;
		V_aod_isn_n = 0;
		mtx_destroy(&V_aod_isn_mtx);
	}
}
VNET_SYSUNINIT(aod_vnet_uninit, SI_SUB_PROTO_FIREWALL, SI_ORDER_ANY,
    aod_vnet_uninit, NULL);

static int
aod_modevent(module_t mod __unused, int type, void *data __unused)
{

	switch (type) {
	case MOD_LOAD:
	case MOD_UNLOAD:
		return (0);	/* the work is done per vnet, above */
	default:
		return (EOPNOTSUPP);
	}
}

static moduledata_t aod_mod = {
	"aod",
	aod_modevent,
	NULL
};

DECLARE_MODULE(aod, aod_mod, SI_SUB_PROTO_FIREWALL, SI_ORDER_ANY);
MODULE_VERSION(aod, 1);
