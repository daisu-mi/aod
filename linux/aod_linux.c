// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Daisuke Miyamoto
 *
 * aod for Linux: Anti OS Detection as a netfilter module.
 * Lineage: daisu-mi/aod (2001, FreeBSD 4.3 kernel patch) and its pfil KLD
 * port for FreeBSD 15.1 (../src/aod.c).  This module does what that one
 * does; the profile table has the same fields and values, and the option
 * handling and the table of sequence numbers follow the same code.
 * Research/defensive use.  Run in an isolated VM.
 *
 * Written against Linux 7.0.
 *
 * Netfilter hooks per network namespace, so a container with its own
 * network namespace can look like one system while the host and the other
 * containers look like others:
 *
 *   LOCAL_OUT:    TTL, DF, IP id, window and option order on SYN and
 *                 SYN|ACK, ack field of bare RST, ICMP echo reply code
 *   LOCAL_IN:     replies to odd-flag probes
 *   PRE_ROUTING:  nothing but the sequence numbers, see below
 *
 * The same hooks exist for IPv6: hop limit, window and option order, flow
 * label, ICMPv6 echo reply code and parameter problem pointer going out,
 * replies to odd-flag probes coming in.  One more hook, at POST_ROUTING,
 * is for neighbor advertisements.
 *
 * Initial sequence numbers are imitated as well (see aod_isn_clock).  The
 * numbers are translated at LOCAL_OUT, after everything else there, and at
 * PRE_ROUTING before connection tracking, so that connection tracking sees
 * the kernel's own numbers in both directions.
 *
 * Where the kernel itself already behaves as the personality asks, the
 * module leaves the kernel alone.  That is the case for the Linux
 * personalities (6, 7) in four places: initial sequence numbers, IP id,
 * the flow label, and the reply to an ICMPv6 echo request with a code.
 *
 * The timestamp clock and ECN are switched with the namespace's own
 * tcp_timestamps and tcp_ecn settings, and put back afterwards.
 *
 * net.ipv4.tcp_emu_kind selects the personality of the namespace the
 * caller is in, for IPv4 and IPv6.  Only root of the host may write it;
 * set a container's value with:
 * nsenter -t <pid of the container> -n sysctl -w ...
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/skbuff.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/icmp.h>
#include <linux/icmpv6.h>
#include <linux/etherdevice.h>
#include <linux/random.h>
#include <linux/sysctl.h>
#include <linux/capability.h>
#include <linux/jiffies.h>
#include <linux/ktime.h>
#include <linux/list.h>
#include <linux/math64.h>
#include <linux/mutex.h>
#include <linux/percpu.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>
#include <net/net_namespace.h>
#include <net/netns/generic.h>
#include <net/ip.h>
#include <net/tcp.h>
#include <net/route.h>
#include <net/checksum.h>
#include <net/ipv6.h>
#include <net/ip6_route.h>
#include <net/ip6_checksum.h>
#include <net/ndisc.h>

#include "aod.h"

#define	AOD_WIN4(w)	{ { (w), (w) }, { (w), (w) } }

/*
 * The same table as in the FreeBSD module.
 * 1 to 5: values from the last 2001 version (src/netinet in daisu-mi/aod).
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
	 * one timestamp clock for all peers, which the entry asks for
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
		/*
		 * The next two lines and the last are what a Linux kernel does
		 * by itself; here they say "leave it to the kernel".
		 */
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
	 * AOD_EMU_LINUX, but with timestamp offsets per connection (the
	 * default of this kernel too).  Nmap 7.98 gives the real host no exact
	 * match, and this personality the same guesses.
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

/*
 * Imitated initial sequence numbers.
 *
 * Under the Windows 11 personality the SYN|ACK of an accepted connection
 * gets the number the imitated system would give it: a keyed hash of the
 * four-tuple plus a clock.  For Windows 11 we have no source: on one source
 * port the numbers of our guest grew by about 333,800 per second, which a
 * count every 3 microseconds gives.  Seen from one source port the numbers
 * then grow as those of the real system do; seen from changing ports they
 * look random, as theirs do.
 *
 * Linux adds the time in units of 64 ns (net/core/secure_seq.c, seq_scale).
 * This kernel does exactly that by itself, so under the Linux personalities
 * (isn_clock 1) nothing is imitated and nothing is translated.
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
 *
 * What is different from the FreeBSD module, because the kernel is:
 *  - A segmentation offload burst (GSO, and GRO on the way in) is one
 *    packet with one TCP header here.  Its numbers are translated like
 *    those of any other segment; lengths are taken from the packet, not
 *    from the IP header.
 *  - The checksum of a packet can be final, pending (CHECKSUM_PARTIAL: the
 *    field holds the sum of the pseudo header only) or already verified.
 *    inet_proto_csum_replace4() does the right thing in each case.
 *  - A header that is shared with a clone is copied before it is changed
 *    (skb_ensure_writable), so nothing is skipped as "not writable".  When
 *    there is no memory for the copy the segment is dropped, and TCP sends
 *    it again.
 *  - A connection inside the namespace (to 127.0.0.1 or to one of its own
 *    addresses) keeps the kernel's numbers.  Both ends pass the same hooks,
 *    and connection tracking would see the client's acknowledgments before
 *    they are translated back and call them invalid.
 */
#ifndef AOD_ISN_MAX
#define	AOD_ISN_MAX	15360	/* connections remembered */
#endif
#define	AOD_ISN_HASH	(AOD_ISN_MAX / 16)
#define	AOD_ISN_IDLE	(300 * HZ)		/* silent this long */
#define	AOD_ISN_OVER	(60 * HZ)		/* closed this long (2 MSL) */
#define	AOD_ISN_HALF	(30 * HZ)		/* never acknowledged */
#define	AOD_ISN_NATIVE	1	/* the isn_clock this kernel has itself */
#define	AOD_C_ACKED	0x01	/* the peer acknowledged something */
#define	AOD_C_RST	0x02	/* a reset the stack sent or would accept */
#define	AOD_C_FOUT	0x04	/* our FIN passed */
#define	AOD_C_FOUTACK	0x08	/* and was acknowledged */
#define	AOD_C_FIN	0x10	/* the peer's FIN passed */
#define	AOD_C_FINACK	0x20	/* and we acknowledged it */
#define	AOD_C_CLOSED	(AOD_C_FOUT | AOD_C_FOUTACK | AOD_C_FIN | AOD_C_FINACK)
struct aod_conn {
	struct hlist_node link;
	struct in6_addr	laddr, faddr;	/* IPv4 in the last 32 bits */
	__be16		lport, fport;
	uint32_t	delta;		/* imitated minus the stack's number */
	/* the next four are the stack's own numbers */
	__be32		iss;		/* sequence number of the SYN|ACK */
	__be32		rcvnxt;		/* acknowledgment we sent last */
	__be32		fin_out;	/* what acknowledges our FIN */
	__be32		fin_in;		/* what acknowledges the peer's FIN */
	uint8_t		flags;
	uint8_t		q;		/* the queue it is on */
	unsigned long	last;		/* jiffies */
	struct list_head qlink;
};
#define	AOD_Q_OVER	0
#define	AOD_Q_HALF	1
#define	AOD_Q_LIVE	2
#define	AOD_Q_NONE	3

/* One set per network namespace. */
struct aod_net {
	int		kind;
	atomic_t	ipid;		/* next IP id, host byte order */
	int		saved_ts;	/* tcp_timestamps before we changed it, -1: untouched */
	int		saved_ecn;	/* tcp_ecn, same */
	struct ctl_table_header *sysctl;
	struct ctl_table *table;
	spinlock_t	isn_lock;	/* the next four */
	struct hlist_head *isn_tbl;
	int		isn_n;		/* entries in the table */
	struct list_head isn_q[3];
	uint32_t	isn_key[2];	/* keys of the hashes */
};

static unsigned int aod_net_id __read_mostly;
static DEFINE_MUTEX(aod_apply_mutex);
/* the segment this module is sending on this CPU right now, if any */
static DEFINE_PER_CPU(const struct sk_buff *, aod_own);

static struct aod_net *
aod_pernet(const struct net *net)
{
	return (net_generic(net, aod_net_id));
}

/*
 * Linux gives every connection its own timestamp offset unless
 * tcp_timestamps is 2.  Windows keeps one clock, and nmap measures that.
 */
static void
aod_apply(struct net *net, struct aod_net *an, int kind)
{
	const struct aod_profile *p = &aod_profiles[kind];

	mutex_lock(&aod_apply_mutex);
	if (p->ts_per_host) {
		if (an->saved_ts < 0)
			an->saved_ts = READ_ONCE(net->ipv4.sysctl_tcp_timestamps);
		WRITE_ONCE(net->ipv4.sysctl_tcp_timestamps, 2);
	} else if (an->saved_ts >= 0) {
		WRITE_ONCE(net->ipv4.sysctl_tcp_timestamps, an->saved_ts);
		an->saved_ts = -1;
	}
	if (p->no_ecn) {
		if (an->saved_ecn < 0)
			an->saved_ecn = READ_ONCE(net->ipv4.sysctl_tcp_ecn);
		WRITE_ONCE(net->ipv4.sysctl_tcp_ecn, 0);
	} else if (an->saved_ecn >= 0) {
		WRITE_ONCE(net->ipv4.sysctl_tcp_ecn, an->saved_ecn);
		an->saved_ecn = -1;
	}
	WRITE_ONCE(an->kind, kind);
	mutex_unlock(&aod_apply_mutex);
}

static int
aod_sysctl_kind(const struct ctl_table *ctl, int write, void *buffer,
    size_t *lenp, loff_t *ppos)
{
	struct aod_net *an = ctl->extra1;
	struct net *net = ctl->extra2;
	int val = READ_ONCE(an->kind), ret;
	struct ctl_table tmp = {
		.data = &val, .maxlen = sizeof(int), .mode = ctl->mode,
	};

	/* root of the host only: root inside a container must not switch it off */
	if (write && !capable(CAP_NET_ADMIN))
		return (-EPERM);
	ret = proc_dointvec(&tmp, write, buffer, lenp, ppos);
	if (ret != 0 || !write)
		return (ret);
	if (val < AOD_EMU_OFF || val > AOD_EMU_MAX)
		return (-EINVAL);
	aod_apply(net, an, val);
	return (0);
}

/*
 * Replace len bytes (even, at an even offset from the start of the
 * transport header) and keep the checksum at *sum right.  The helper
 * leaves the checksum alone when it is still pending (CHECKSUM_PARTIAL:
 * only the pseudo header is summed so far) and fixes it up otherwise.
 */
static void
aod_replace(struct sk_buff *skb, __sum16 *sum, uint8_t *dst,
    const uint8_t *src, int len)
{
	__be16 o, n;
	int i;

	for (i = 0; i + 1 < len; i += 2) {
		memcpy(&o, dst + i, 2);
		memcpy(&n, src + i, 2);
		if (o == n)
			continue;
		memcpy(dst + i, &n, 2);
		inet_proto_csum_replace2(sum, skb, o, n, false);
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

static uint32_t
aod_fold6(const struct in6_addr *a)
{
	return ((__force uint32_t)(a->s6_addr32[0] ^ a->s6_addr32[1] ^
	    a->s6_addr32[2] ^ a->s6_addr32[3]));
}

/* Does this personality ask for numbers the kernel does not make itself? */
static bool
aod_isn_imitated(int kind)
{
	return (kind > AOD_EMU_FREEBSD && kind <= AOD_EMU_MAX &&
	    aod_profiles[kind].isn_clock != 0 &&
	    aod_profiles[kind].isn_clock != AOD_ISN_NATIVE);
}

/* The number as the imitated system builds it. */
static uint32_t
aod_isn_clock(const struct aod_net *an, int which,
    const struct in6_addr *laddr, const struct in6_addr *faddr, __be16 lport,
    __be16 fport)
{
	uint64_t now;
	uint32_t h;

	h = aod_mix(aod_fold6(laddr) ^ an->isn_key[0]);
	h ^= aod_fold6(faddr);
	h = aod_mix(h ^ ((uint32_t)(__force uint16_t)lport << 16) ^
	    (__force uint16_t)fport ^ an->isn_key[1]);
	now = ktime_get_ns();
	if (which == 1)		/* Linux; not reached on this kernel */
		return (h + (uint32_t)(now >> 6));
	return (h + (uint32_t)div_u64(now, 3000));
}

static unsigned int
aod_isn_hash(const struct in6_addr *faddr, __be16 lport, __be16 fport)
{
	return (aod_mix(aod_fold6(faddr) ^
	    ((uint32_t)(__force uint16_t)lport << 16) ^
	    (__force uint16_t)fport) % AOD_ISN_HASH);
}

/* Find the entry of a connection.  Called with the lock held. */
static struct aod_conn *
aod_isn_find(struct aod_net *an, const struct in6_addr *laddr,
    const struct in6_addr *faddr, __be16 lport, __be16 fport)
{
	struct aod_conn *c;

	hlist_for_each_entry(c, &an->isn_tbl[aod_isn_hash(faddr, lport, fport)],
	    link) {
		if (c->lport == lport && c->fport == fport &&
		    ipv6_addr_equal(&c->faddr, faddr) &&
		    ipv6_addr_equal(&c->laddr, laddr))
			return (c);
	}
	return (NULL);
}

/* Take an entry out of the table.  Called with the lock held. */
static void
aod_isn_free(struct aod_net *an, struct aod_conn *c)
{
	if (c->q != AOD_Q_NONE)
		list_del(&c->qlink);
	hlist_del(&c->link);
	WRITE_ONCE(an->isn_n, an->isn_n - 1);
	kfree(c);
}

/*
 * Put an entry at its place on the queues after it was used.  Called with
 * the lock held.
 */
static void
aod_isn_place(struct aod_net *an, struct aod_conn *c)
{
	if (c->q != AOD_Q_NONE)
		list_del(&c->qlink);
	if ((c->flags & AOD_C_RST) != 0) {
		c->q = AOD_Q_OVER;
		list_add(&c->qlink, &an->isn_q[c->q]);
		return;
	}
	if ((c->flags & AOD_C_CLOSED) == AOD_C_CLOSED)
		c->q = AOD_Q_OVER;
	else if ((c->flags & AOD_C_ACKED) == 0)
		c->q = AOD_Q_HALF;
	else
		c->q = AOD_Q_LIVE;
	list_add_tail(&c->qlink, &an->isn_q[c->q]);
}

/*
 * Make room for one entry in a full table: a connection that was reset or
 * that closed a while ago, else one whose SYN|ACK was not acknowledged for
 * a while, else one that was silent for a long time.  Called with the lock
 * held.
 */
static noinline void
aod_isn_expire(struct aod_net *an, unsigned long now)
{
	struct aod_conn *c;

	c = list_first_entry_or_null(&an->isn_q[AOD_Q_OVER], struct aod_conn,
	    qlink);
	if (c != NULL && ((c->flags & AOD_C_RST) != 0 ||
	    time_after(now, c->last + AOD_ISN_OVER))) {
		aod_isn_free(an, c);
		return;
	}
	c = list_first_entry_or_null(&an->isn_q[AOD_Q_HALF], struct aod_conn,
	    qlink);
	if (c != NULL && time_after(now, c->last + AOD_ISN_HALF)) {
		aod_isn_free(an, c);
		return;
	}
	c = list_first_entry_or_null(&an->isn_q[AOD_Q_LIVE], struct aod_conn,
	    qlink);
	if (c != NULL && time_after(now, c->last + AOD_ISN_IDLE))
		aod_isn_free(an, c);
}

/* Is there anything to do for sequence numbers in this namespace? */
static bool
aod_isn_wanted(const struct aod_net *an)
{
	return (READ_ONCE(an->isn_n) != 0 ||
	    aod_isn_imitated(READ_ONCE(an->kind)));
}

/*
 * Apply the imitated numbers to one TCP segment whose IP header of hlen
 * bytes starts at the network header.  out: the segment leaves this host.
 * Runs also when the personality is off, so that connections that got such
 * a number keep working.  Returns the verdict for the packet: NF_DROP when
 * the segment has to be translated and cannot be.
 */
static unsigned int
aod_isn_segment(struct aod_net *an, struct sk_buff *skb, int hlen, bool v6,
    bool out)
{
	struct in6_addr laddr, faddr;
	struct aod_conn *c;
	struct tcphdr *th;
	__be32 old, new;
	__be16 lport, fport;
	uint8_t *cp, *end;
	unsigned long now;
	const struct dst_entry *dst;
	unsigned int verdict = NF_ACCEPT;
	int kind, off, thlen, tlen;
	bool imitate, syn, synack, ack, fin, rst;

	off = skb_network_offset(skb) + hlen;
	if (!pskb_may_pull(skb, off + sizeof(struct tcphdr)))
		return (NF_ACCEPT);
	th = (struct tcphdr *)(skb->data + off);
	thlen = th->doff << 2;
	if (thlen < (int)sizeof(struct tcphdr) ||
	    skb->len < (unsigned int)(off + thlen) ||
	    !pskb_may_pull(skb, off + thlen))
		return (NF_ACCEPT);
	th = (struct tcphdr *)(skb->data + off);
	/* the data of all the segments of a burst; the IP header may say 0 */
	tlen = skb->len - off - thlen;

	memset(&laddr, 0, sizeof(laddr));
	memset(&faddr, 0, sizeof(faddr));
	if (v6) {
		const struct ipv6hdr *ip6h = ipv6_hdr(skb);

		laddr = out ? ip6h->saddr : ip6h->daddr;
		faddr = out ? ip6h->daddr : ip6h->saddr;
	} else {
		const struct iphdr *iph = ip_hdr(skb);

		laddr.s6_addr32[3] = out ? iph->saddr : iph->daddr;
		faddr.s6_addr32[3] = out ? iph->daddr : iph->saddr;
	}
	lport = out ? th->source : th->dest;
	fport = out ? th->dest : th->source;
	ack = th->ack;
	fin = th->fin;
	rst = th->rst;
	syn = th->syn && !ack && !fin && !rst;
	synack = th->syn && ack && !fin && !rst;

	now = jiffies;
	spin_lock_bh(&an->isn_lock);
	if (an->isn_tbl == NULL)
		goto done;
	c = aod_isn_find(an, &laddr, &faddr, lport, fport);
	kind = READ_ONCE(an->kind);
	imitate = aod_isn_imitated(kind);
	/* a connection inside this namespace keeps the kernel's numbers */
	dst = out ? skb_dst(skb) : NULL;
	if (dst != NULL && dst->dev != NULL &&
	    (dst->dev->flags & IFF_LOOPBACK) != 0)
		imitate = false;
	if (c == NULL && !(out && imitate && synack))
		goto done;
	/*
	 * This segment has an entry or is about to get one, so it will be
	 * written.  The header may be shared with a clone (a capture, or the
	 * copy TCP keeps for sending again): get our own first, before the
	 * table is touched.  Without memory for that the segment is dropped
	 * and TCP sends it again.
	 */
	if (skb_ensure_writable(skb, off + thlen) != 0) {
		verdict = NF_DROP;
		goto done;
	}
	th = (struct tcphdr *)(skb->data + off);
	if (c != NULL && out && (syn || (synack && (c->iss != th->seq ||
	    c->rcvnxt != th->ack_seq || (c->flags & AOD_C_RST) != 0)))) {
		/*
		 * The stack starts another connection between these
		 * addresses and ports: one it opens itself, or one it accepts
		 * (a SYN|ACK sent again has the same numbers as the first).
		 */
		if (syn || !imitate) {
			aod_isn_free(an, c);
			c = NULL;
		} else {
			c->delta = aod_isn_clock(an,
			    aod_profiles[kind].isn_clock, &laddr, &faddr,
			    lport, fport) - ntohl(th->seq);
			c->iss = th->seq;
			c->flags = 0;
		}
	} else if (c == NULL && out && imitate && synack) {
		/* a connection is being accepted: give it the next number */
		if (an->isn_n >= AOD_ISN_MAX)
			aod_isn_expire(an, now);
		if (an->isn_n < AOD_ISN_MAX)
			c = kzalloc(sizeof(*c), GFP_ATOMIC | __GFP_NOWARN);
		if (c != NULL) {
			c->laddr = laddr;
			c->faddr = faddr;
			c->lport = lport;
			c->fport = fport;
			c->delta = aod_isn_clock(an,
			    aod_profiles[kind].isn_clock, &laddr, &faddr,
			    lport, fport) - ntohl(th->seq);
			c->iss = th->seq;
			c->q = AOD_Q_NONE;
			hlist_add_head(&c->link, &an->isn_tbl[aod_isn_hash(
			    &faddr, lport, fport)]);
			WRITE_ONCE(an->isn_n, an->isn_n + 1);
		}
	}
	if (c == NULL)
		goto done;
	c->last = now;

	if (out) {
		old = th->seq;
		new = htonl(ntohl(old) + c->delta);
		th->seq = new;
		inet_proto_csum_replace4(&th->check, skb, old, new, false);
		if (rst) {
			c->flags |= AOD_C_RST;
		} else {
			/* the stack still sends on it, so it is not over */
			c->flags &= ~AOD_C_RST;
			if (ack) {
				c->rcvnxt = th->ack_seq;
				if ((c->flags & AOD_C_FIN) != 0 &&
				    th->ack_seq == c->fin_in)
					c->flags |= AOD_C_FINACK;
			}
			if (fin) {
				c->fin_out = htonl(ntohl(old) + tlen + 1);
				c->flags |= AOD_C_FOUT;
			}
		}
	} else {
		if (ack) {
			old = th->ack_seq;
			new = htonl(ntohl(old) - c->delta);
			th->ack_seq = new;
			inet_proto_csum_replace4(&th->check, skb, old, new,
			    false);
		}
		if (rst) {
			/* the stack takes a reset only with this number */
			if (th->seq == c->rcvnxt)
				c->flags |= AOD_C_RST;
		} else {
			if (ack) {
				c->flags |= AOD_C_ACKED;
				if ((c->flags & AOD_C_FOUT) != 0 &&
				    th->ack_seq == c->fin_out)
					c->flags |= AOD_C_FOUTACK;
			}
			if (fin) {
				c->fin_in = htonl(ntohl(th->seq) + tlen + 1);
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
			if (*cp == TCPOPT_SACK &&
			    ((cp - (uint8_t *)th) & 1) == 0) {
				uint8_t *bp;

				for (bp = cp + 2; bp + 4 <= cp + olen; bp += 4) {
					memcpy(&old, bp, 4);
					new = htonl(ntohl(old) - c->delta);
					memcpy(bp, &new, 4);
					inet_proto_csum_replace4(&th->check,
					    skb, old, new, false);
				}
			}
			cp += olen;
		}
	}
	aod_isn_place(an, c);
done:
	spin_unlock_bh(&an->isn_lock);
	return (verdict);
}

static unsigned int
aod_isn_v4(struct aod_net *an, struct sk_buff *skb, bool out)
{
	const struct iphdr *iph;
	int hlen;

	if (!aod_isn_wanted(an) ||
	    !pskb_may_pull(skb, skb_network_offset(skb) + sizeof(struct iphdr)))
		return (NF_ACCEPT);
	iph = ip_hdr(skb);
	hlen = iph->ihl << 2;
	if (iph->version != 4 || hlen < (int)sizeof(struct iphdr) ||
	    iph->protocol != IPPROTO_TCP || ip_is_fragment(iph))
		return (NF_ACCEPT);
	return (aod_isn_segment(an, skb, hlen, false, out));
}

static unsigned int
aod_isn_v6(struct aod_net *an, struct sk_buff *skb, bool out)
{
	const struct ipv6hdr *ip6h;

	if (!aod_isn_wanted(an) ||
	    !pskb_may_pull(skb, skb_network_offset(skb) + sizeof(struct ipv6hdr)))
		return (NF_ACCEPT);
	ip6h = ipv6_hdr(skb);
	if (ip6h->version != 6 || ip6h->nexthdr != IPPROTO_TCP)
		return (NF_ACCEPT);
	return (aod_isn_segment(an, skb, sizeof(struct ipv6hdr), true, out));
}

static uint16_t
aod_next_ipid(struct aod_net *an, const struct aod_profile *p, bool syn)
{
	unsigned int stride, id;

	stride = p->ipid_stride;
	if (syn && p->ipid_zero_on_syn) {
		atomic_set(&an->ipid, stride);
		return (0);
	}
	do {
		id = atomic_fetch_add(stride, &an->ipid);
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
		if (opt == TCPOPT_MSS && optlen == TCPOLEN_MSS) {
			o->mss = true;
			memcpy(o->mssval, cp + 2, 2);
		} else if (opt == TCPOPT_WINDOW && optlen == TCPOLEN_WINDOW) {
			o->ws = true;
			o->wsval = cp[2];
		} else if (opt == TCPOPT_SACK_PERM &&
		    optlen == TCPOLEN_SACK_PERM) {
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

	*cp++ = TCPOPT_MSS;
	*cp++ = TCPOLEN_MSS;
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
			*cp++ = TCPOPT_SACK_PERM;
			*cp++ = TCPOLEN_SACK_PERM;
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
			*cp++ = TCPOPT_SACK_PERM;
			*cp++ = TCPOLEN_SACK_PERM;
		}
	}
	return (cp - buf);
}

/*
 * Outbound TCP.  Exactly one of iph and ip6h is not NULL; nhlen is the
 * length of that header.  The TCP checksum is either still pending
 * (CHECKSUM_PARTIAL) or final; aod_replace() handles both.
 */
static void
aod_out_tcp(const struct aod_profile *p, struct sk_buff *skb,
    struct iphdr *iph, struct ipv6hdr *ip6h, int nhlen, struct tcphdr *th)
{
	struct aod_opts o;
	uint8_t buf[MAX_TCP_OPTION_SPACE], *optp;
	__be32 ack;
	__be16 new16;
	uint16_t win;
	int optlen, newlen, tcplen;

	if (iph == NULL)
		;
	else if (p->set_df == AOD_DF_ON)
		iph->frag_off |= htons(IP_DF);
	else if (p->set_df == AOD_DF_OFF)
		iph->frag_off &= ~htons(IP_DF);

	/* T4 and T6 of nmap: Windows leaves something in the ack field */
	if (p->rst_ack_other && th->rst && !th->ack && !th->syn && !th->fin &&
	    th->ack_seq == 0) {
		if (iph == NULL && p->rst_ack_seq6)
			ack = th->seq;
		else
			ack = (__force __be32)get_random_u32() | htonl(0x00010000);
		aod_replace(skb, &th->check, (uint8_t *)&th->ack_seq,
		    (uint8_t *)&ack, 4);
	}

	if (!th->syn || th->fin || th->rst)
		return;

	memset(&o, 0, sizeof(o));
	optlen = (th->doff << 2) - (int)sizeof(struct tcphdr);
	optp = (uint8_t *)(th + 1);
	if (optlen > 0 && optlen <= MAX_TCP_OPTION_SPACE) {
		aod_opts_parse(optp, optlen, &o);
		if (p->opt_order != AOD_OPT_LEAVE && o.mss && !o.other) {
			/* a smaller shift only makes the peer see less room */
			if (o.ws && p->wscale != 0 && p->wscale < o.wsval)
				o.wsval = p->wscale;
			/* our own SYN goes out without the timestamp */
			if (p->strip_ts && !th->ack)
				o.ts = false;
			memset(buf, 0, sizeof(buf));
			newlen = aod_opts_emit(p->opt_order, &o, buf);
			tcplen = (int)sizeof(struct tcphdr) + optlen;
			if (newlen == optlen)
				aod_replace(skb, &th->check, optp, buf, optlen);
			else if (newlen < optlen && (newlen & 3) == 0 &&
			    skb->ip_summed == CHECKSUM_PARTIAL &&
			    !skb_is_nonlinear(skb) &&
			    skb->len == (unsigned int)(nhlen + tcplen)) {
				/*
				 * Shorter options on a segment without data:
				 * cut the tail.  The checksum is still
				 * pending, so only the pseudo header sum has
				 * to follow the new length.
				 */
				memcpy(optp, buf, newlen);
				tcplen = (int)sizeof(struct tcphdr) + newlen;
				th->doff = tcplen >> 2;
				__skb_trim(skb, nhlen + tcplen);
				if (iph != NULL) {
					iph->tot_len = htons(nhlen + tcplen);
					th->check = ~tcp_v4_check(tcplen,
					    iph->saddr, iph->daddr, 0);
				} else {
					ip6h->payload_len = htons(tcplen);
					th->check = ~tcp_v6_check(tcplen,
					    &ip6h->saddr, &ip6h->daddr, 0);
				}
			}
		}
	}

	if (!th->ack)
		win = (iph == NULL && p->syn_win6 != 0) ? p->syn_win6 :
		    p->syn_win;
	else if (iph == NULL && p->synack_win6[o.ts][o.ws] != 0)
		win = p->synack_win6[o.ts][o.ws];
	else
		win = p->synack_win[o.ts][o.ws];
	if (win != 0) {
		new16 = htons(win);
		aod_replace(skb, &th->check, (uint8_t *)&th->window,
		    (uint8_t *)&new16, 2);
	}
}

/*
 * Outbound hook.  The sequence number first, on every TCP segment and also
 * with the personality off.  The rest leaves fragments and segmentation
 * offload bursts alone, as the FreeBSD module does.  The IP header checksum
 * is already there at this point, so it is computed again at the end.
 */
static unsigned int
aod_hook_out(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	struct aod_net *an = aod_pernet(state->net);
	const struct aod_profile *p;
	struct iphdr *iph;
	struct tcphdr *th = NULL;
	struct icmphdr *icmph;
	bool syn = false, setid;
	uint8_t ttl;
	int kind, hlen, need;

	/* a reply this module built keeps the numbers it was given */
	if (this_cpu_read(aod_own) != skb &&
	    aod_isn_v4(an, skb, true) == NF_DROP)
		return (NF_DROP);
	kind = READ_ONCE(an->kind);
	if (kind <= AOD_EMU_FREEBSD || kind > AOD_EMU_MAX)
		return (NF_ACCEPT);
	p = &aod_profiles[kind];

	if (!pskb_may_pull(skb, sizeof(struct iphdr)))
		return (NF_ACCEPT);
	iph = ip_hdr(skb);
	hlen = iph->ihl << 2;
	/* leave fragments and segmentation offload bursts alone */
	if (iph->version != 4 || hlen < (int)sizeof(struct iphdr) ||
	    ip_is_fragment(iph) || skb_is_gso(skb))
		return (NF_ACCEPT);
	need = hlen;
	if (iph->protocol == IPPROTO_TCP)
		need += sizeof(struct tcphdr);
	else if (iph->protocol == IPPROTO_ICMP)
		need += sizeof(struct icmphdr);
	if (skb->len < need)
		return (NF_ACCEPT);
	if (iph->protocol == IPPROTO_TCP) {
		if (!pskb_may_pull(skb, need))
			return (NF_ACCEPT);
		th = (struct tcphdr *)(skb_network_header(skb) + hlen);
		need = hlen + (th->doff << 2);
		if (th->doff < 5 || skb->len < need)
			return (NF_ACCEPT);
	}
	if (skb_ensure_writable(skb, need) != 0)
		return (NF_ACCEPT);
	iph = ip_hdr(skb);

	/* TTL: only when the sender left the system default */
	ttl = iph->protocol == IPPROTO_ICMP ? p->icmp_ttl : p->ttl;
	if (ttl != 0 && iph->ttl == READ_ONCE(state->net->ipv4.sysctl_ip_default_ttl))
		iph->ttl = ttl;

	/*
	 * The Linux personalities ask for the ids of Linux (ipid_jitter),
	 * which the FreeBSD module has to make up and this kernel gives by
	 * itself: its ids are kept on every packet.
	 */
	setid = p->ipid_stride != 0 && !p->ipid_tcp_only && !p->ipid_jitter;
	if (iph->protocol == IPPROTO_TCP) {
		th = (struct tcphdr *)((uint8_t *)iph + hlen);
		aod_out_tcp(p, skb, iph, NULL, hlen, th);
		syn = th->syn;
		if (p->ipid_tcp_only && !p->ipid_jitter)
			setid = !th->rst && !(th->syn && th->ack);
	} else if (iph->protocol == IPPROTO_ICMP) {
		icmph = (struct icmphdr *)((uint8_t *)iph + hlen);
		if (p->echo_code0 && icmph->type == ICMP_ECHOREPLY &&
		    icmph->code != 0) {
			uint8_t fixed[2] = { ICMP_ECHOREPLY, 0 };

			aod_replace(skb, &icmph->checksum, (uint8_t *)icmph,
			    fixed, 2);
		}
	}

	if (setid)
		iph->id = htons(aod_next_ipid(an, p, syn));
	ip_send_check(iph);
	return (NF_ACCEPT);
}

/*
 * Send a segment this module built.  It passes the outbound hook like any
 * other, which must not translate its numbers: the hook knows it by the
 * note left here.  Hooks run with preemption off on the CPU that sends.
 */
static void
aod_send_own(struct net *net, struct sk_buff *nskb, bool v6)
{
	local_bh_disable();
	this_cpu_write(aod_own, nskb);
	if (v6)
		ip6_local_out(net, NULL, nskb);
	else
		ip_local_out(net, NULL, nskb);
	this_cpu_write(aod_own, NULL);
	local_bh_enable();
}

/*
 * Send a bare RST|ACK back to the sender of (oiph, oth).
 * seq and ack are in network byte order.
 */
static void
aod_tcp_reply(struct net *net, const struct iphdr *oiph,
    const struct tcphdr *oth, __be32 seq, __be32 ack)
{
	struct flowi4 fl4 = {
		.daddr = oiph->saddr, .saddr = oiph->daddr,
		.flowi4_proto = IPPROTO_TCP,
	};
	struct sk_buff *nskb;
	struct rtable *rt;
	struct iphdr *iph;
	struct tcphdr *th;

	rt = ip_route_output_key(net, &fl4);
	if (IS_ERR(rt))
		return;
	nskb = alloc_skb(sizeof(*iph) + sizeof(*th) + LL_MAX_HEADER, GFP_ATOMIC);
	if (nskb == NULL) {
		ip_rt_put(rt);
		return;
	}
	skb_reserve(nskb, LL_MAX_HEADER);
	skb_dst_set(nskb, &rt->dst);
	nskb->protocol = htons(ETH_P_IP);

	skb_reset_network_header(nskb);
	iph = skb_put_zero(nskb, sizeof(*iph));
	iph->version = 4;
	iph->ihl = sizeof(*iph) >> 2;
	iph->frag_off = htons(IP_DF);
	iph->ttl = ip4_dst_hoplimit(&rt->dst);
	iph->protocol = IPPROTO_TCP;
	iph->saddr = oiph->daddr;
	iph->daddr = oiph->saddr;

	skb_reset_transport_header(nskb);
	th = skb_put_zero(nskb, sizeof(*th));
	th->source = oth->dest;
	th->dest = oth->source;
	th->seq = seq;
	th->ack_seq = ack;
	th->doff = sizeof(*th) >> 2;
	th->rst = 1;
	th->ack = 1;
	th->check = ~tcp_v4_check(sizeof(*th), iph->saddr, iph->daddr, 0);
	nskb->ip_summed = CHECKSUM_PARTIAL;
	nskb->csum_start = (unsigned char *)th - nskb->head;
	nskb->csum_offset = offsetof(struct tcphdr, check);

	aod_send_own(net, nskb, false);	/* passes aod_hook_out */
}

/*
 * Overwrite the timestamp option of an inbound segment with NOPs.  th
 * points into the linear, writable part of the packet with its options.
 */
static void
aod_in_strip_ts(struct sk_buff *skb, struct tcphdr *th)
{
	static const uint8_t nops[TCPOLEN_TIMESTAMP] = {
		TCPOPT_NOP, TCPOPT_NOP, TCPOPT_NOP, TCPOPT_NOP, TCPOPT_NOP,
		TCPOPT_NOP, TCPOPT_NOP, TCPOPT_NOP, TCPOPT_NOP, TCPOPT_NOP
	};
	uint8_t buf[MAX_TCP_OPTION_SPACE], *cp;
	int len, optlen, i;

	len = (th->doff << 2) - (int)sizeof(struct tcphdr);
	if (len <= 0 || len > MAX_TCP_OPTION_SPACE)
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
	aod_replace(skb, &th->check, cp, buf, len);
}

/*
 * A SYN that offers timestamps to a personality that never accepts them:
 * blank the offer so that the kernel never uses it.  nhlen is the length
 * of the IP header in front of the TCP header.
 */
static void
aod_in_refuse_ts(struct sk_buff *skb, int nhlen)
{
	struct tcphdr *th;
	int off, thlen;

	off = skb_network_offset(skb) + nhlen;
	th = (struct tcphdr *)(skb->data + off);
	thlen = th->doff << 2;
	if (!th->syn || th->ack || th->rst ||
	    thlen <= (int)sizeof(struct tcphdr) ||
	    skb->len < (unsigned int)(off + thlen) ||
	    skb_ensure_writable(skb, off + thlen) != 0)
		return;
	aod_in_strip_ts(skb, (struct tcphdr *)(skb->data + off));
}

/*
 * Inbound, before routing and before connection tracking: nothing but the
 * sequence numbers.  An entry exists only for a connection this namespace
 * accepted, so a packet that is merely passing through never matches one.
 */
static unsigned int
aod_hook_pre(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	return (aod_isn_v4(aod_pernet(state->net), skb, false));
}

static unsigned int
aod_hook_pre6(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	return (aod_isn_v6(aod_pernet(state->net), skb, false));
}

/* Inbound hook: only what is addressed to this namespace gets here. */
static unsigned int
aod_hook_in(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	struct aod_net *an = aod_pernet(state->net);
	const struct aod_profile *p;
	struct iphdr *iph;
	struct tcphdr *th;
	int kind, hlen, tlen;

	kind = READ_ONCE(an->kind);
	if (kind <= AOD_EMU_FREEBSD || kind > AOD_EMU_MAX)
		return (NF_ACCEPT);
	p = &aod_profiles[kind];

	if (!pskb_may_pull(skb, sizeof(struct iphdr)))
		return (NF_ACCEPT);
	iph = ip_hdr(skb);
	hlen = iph->ihl << 2;
	if (iph->version != 4 || iph->protocol != IPPROTO_TCP ||
	    hlen < (int)sizeof(struct iphdr) || ip_is_fragment(iph) ||
	    skb->pkt_type != PACKET_HOST ||
	    !pskb_may_pull(skb, hlen + sizeof(struct tcphdr)))
		return (NF_ACCEPT);
	iph = ip_hdr(skb);
	th = (struct tcphdr *)((uint8_t *)iph + hlen);

	if (!th->syn && !th->fin && !th->rst && !th->ack && !th->psh &&
	    !th->urg && p->null_reply != AOD_NULL_LEAVE) {
		aod_tcp_reply(state->net, iph, th,
		    p->null_reply == AOD_NULL_RSTACK_SEQ ? th->ack_seq : 0,
		    th->seq);
		return (NF_DROP);
	}

	/*
	 * FIN, PSH or URG with none of SYN, RST and ACK: some stacks reset
	 * these even on a listening port, which makes FIN and Xmas scans
	 * report every port as closed.
	 */
	if (p->rst_noack && !th->syn && !th->rst && !th->ack) {
		tlen = (int)ntohs(iph->tot_len) - hlen - (th->doff << 2);
		if (tlen < 0)
			tlen = 0;
		if (th->fin)
			tlen++;
		aod_tcp_reply(state->net, iph, th, 0,
		    htonl(ntohl(th->seq) + tlen));
		return (NF_DROP);
	}

	if (th->syn && th->fin && !th->rst && !th->ack) {
		if (p->synfin_reply == AOD_SYNFIN_RSTACK)
			aod_tcp_reply(state->net, iph, th, 0,
			    htonl(ntohl(th->seq) + 2));
		if (p->synfin_reply != AOD_SYNFIN_LEAVE)
			return (NF_DROP);
	}

	/* ECN is refused with the namespace's tcp_ecn, see aod_apply() */
	if (p->refuse_ts)
		aod_in_refuse_ts(skb, hlen);
	return (NF_ACCEPT);
}

/*
 * Linux gives its resets, ICMPv6 errors and echo replies a flow label.
 * FreeBSD sends them with label 0, and so did our Windows 11 guest, so
 * under every personality but the Linux ones the label is taken out again.
 * th is NULL unless the packet is TCP.
 */
static void
aod_out6_noflow(struct ipv6hdr *ip6h, const struct tcphdr *th)
{
	const struct icmp6hdr *icmp6h;

	if (ip6h->nexthdr == IPPROTO_TCP) {
		if (th == NULL || !th->rst)
			return;
	} else if (ip6h->nexthdr == IPPROTO_ICMPV6) {
		icmp6h = (const struct icmp6hdr *)(ip6h + 1);
		if ((icmp6h->icmp6_type & ICMPV6_INFOMSG_MASK) != 0 &&
		    icmp6h->icmp6_type != ICMPV6_ECHO_REPLY)
			return;
	} else
		return;
	/* the label is in no checksum */
	*(__be32 *)ip6h &= ~IPV6_FLOWLABEL_MASK;
}

/*
 * IPv6, outbound.  Only TCP that follows the IPv6 header directly is
 * rewritten.  The hop limit is changed only when the sender left the
 * default of the route, so neighbour discovery (255) stays as it is.
 */
static unsigned int
aod_hook_out6(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	struct aod_net *an = aod_pernet(state->net);
	const struct aod_profile *p;
	struct ipv6hdr *ip6h;
	struct tcphdr *th = NULL;
	struct dst_entry *dst;
	uint8_t hlim;
	int kind, need;

	/* a reply this module built keeps the numbers it was given */
	if (this_cpu_read(aod_own) != skb &&
	    aod_isn_v6(an, skb, true) == NF_DROP)
		return (NF_DROP);
	kind = READ_ONCE(an->kind);
	if (kind <= AOD_EMU_FREEBSD || kind > AOD_EMU_MAX)
		return (NF_ACCEPT);
	p = &aod_profiles[kind];

	if (!pskb_may_pull(skb, sizeof(struct ipv6hdr)))
		return (NF_ACCEPT);
	ip6h = ipv6_hdr(skb);
	if (ip6h->version != 6 || skb_is_gso(skb))
		return (NF_ACCEPT);
	need = sizeof(struct ipv6hdr);
	if (ip6h->nexthdr == IPPROTO_TCP) {
		need += sizeof(struct tcphdr);
		if (skb->len < need || !pskb_may_pull(skb, need))
			return (NF_ACCEPT);
		th = (struct tcphdr *)(skb_network_header(skb) +
		    sizeof(struct ipv6hdr));
		need = sizeof(struct ipv6hdr) + (th->doff << 2);
		if (th->doff < 5 || skb->len < need)
			return (NF_ACCEPT);
	} else if (ip6h->nexthdr == IPPROTO_ICMPV6) {
		need += sizeof(struct icmp6hdr);
		if (skb->len < need || !pskb_may_pull(skb, need))
			return (NF_ACCEPT);
	}
	if (skb_ensure_writable(skb, need) != 0)
		return (NF_ACCEPT);
	ip6h = ipv6_hdr(skb);

	dst = skb_dst(skb);
	hlim = ip6h->nexthdr == IPPROTO_ICMPV6 ? p->icmp_ttl : p->ttl;
	if (hlim != 0 && dst != NULL && ip6h->hop_limit == ip6_dst_hoplimit(dst))
		ip6h->hop_limit = hlim;

	if (ip6h->nexthdr == IPPROTO_TCP) {
		th = (struct tcphdr *)(ip6h + 1);
		if (!p->flow6)
			aod_out6_noflow(ip6h, th);
		aod_out_tcp(p, skb, NULL, ip6h, sizeof(struct ipv6hdr), th);
	} else if (ip6h->nexthdr == IPPROTO_ICMPV6) {
		struct icmp6hdr *icmp6h = (struct icmp6hdr *)(ip6h + 1);

		if (!p->flow6)
			aod_out6_noflow(ip6h, NULL);
		/* Linux repeats the code of the request; Windows answers 0 */
		if (p->echo_code0 && icmp6h->icmp6_type == ICMPV6_ECHO_REPLY &&
		    icmp6h->icmp6_code != 0) {
			uint8_t fixed[2] = { ICMPV6_ECHO_REPLY, 0 };

			aod_replace(skb, &icmp6h->icmp6_cksum,
			    (uint8_t *)icmp6h, fixed, 2);
		}
		/*
		 * A parameter problem message for an unrecognized next
		 * header: Linux points at the next header field that named
		 * it; our Windows 11 guest answered nmap's extension header
		 * probe with pointer 40, the first byte after the IPv6 header.
		 */
		if (p->pp_nexthdr != 0 &&
		    icmp6h->icmp6_type == ICMPV6_PARAMPROB &&
		    icmp6h->icmp6_code == ICMPV6_UNK_NEXTHDR) {
			__be32 ptr = htonl(p->pp_nexthdr);

			aod_replace(skb, &icmp6h->icmp6_cksum,
			    (uint8_t *)&icmp6h->icmp6_pointer,
			    (uint8_t *)&ptr, 4);
		}
	}
	return (NF_ACCEPT);
}

/*
 * Neighbor advertisements.  (They pass LOCAL_OUT too, where aod_hook_out6
 * leaves them as they are; this hook sits at POST_ROUTING.)  Windows answers a solicitation that carries no link-layer
 * address with the override flag set and its own address attached; Linux
 * sends neither in that case.
 */
static unsigned int
aod_hook_post6(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	struct aod_net *an = aod_pernet(state->net);
	const struct net_device *dev = state->out;
	struct ipv6hdr *ip6h;
	struct nd_msg *na;
	uint8_t *opt;
	int kind, len;

	kind = READ_ONCE(an->kind);
	if (kind <= AOD_EMU_FREEBSD || kind > AOD_EMU_MAX ||
	    !aod_profiles[kind].na_lladdr)
		return (NF_ACCEPT);

	len = sizeof(*ip6h) + sizeof(*na);
	if (dev == NULL || dev->addr_len != ETH_ALEN || skb->len != len ||
	    skb_is_nonlinear(skb) || skb->ip_summed == CHECKSUM_PARTIAL)
		return (NF_ACCEPT);
	ip6h = ipv6_hdr(skb);
	na = (struct nd_msg *)(ip6h + 1);
	if (ip6h->version != 6 || ip6h->nexthdr != IPPROTO_ICMPV6 ||
	    ip6h->hop_limit != 255 ||
	    na->icmph.icmp6_type != NDISC_NEIGHBOUR_ADVERTISEMENT ||
	    !na->icmph.icmp6_solicited)
		return (NF_ACCEPT);
	if (skb_ensure_writable(skb, len) != 0)
		return (NF_ACCEPT);
	if (skb_tailroom(skb) < 8 &&
	    pskb_expand_head(skb, 0, 8, GFP_ATOMIC) != 0)
		return (NF_ACCEPT);
	opt = skb_put(skb, 8);
	opt[0] = ND_OPT_TARGET_LL_ADDR;
	opt[1] = 1;
	memcpy(opt + 2, dev->dev_addr, ETH_ALEN);
	ip6h = ipv6_hdr(skb);
	na = (struct nd_msg *)(ip6h + 1);
	na->icmph.icmp6_override = 1;
	ip6h->payload_len = htons(sizeof(*na) + 8);
	na->icmph.icmp6_cksum = 0;
	na->icmph.icmp6_cksum = csum_ipv6_magic(&ip6h->saddr, &ip6h->daddr,
	    sizeof(*na) + 8, IPPROTO_ICMPV6,
	    csum_partial(na, sizeof(*na) + 8, 0));
	return (NF_ACCEPT);
}

/* IPv6 version of aod_tcp_reply.  dev is where the probe came in. */
static void
aod_tcp_reply6(struct net *net, const struct net_device *dev,
    const struct ipv6hdr *oip6h, const struct tcphdr *oth, __be32 seq,
    __be32 ack)
{
	struct flowi6 fl6 = {
		.flowi6_proto = IPPROTO_TCP,
		.saddr = oip6h->daddr, .daddr = oip6h->saddr,
		.fl6_sport = oth->dest, .fl6_dport = oth->source,
	};
	struct sk_buff *nskb;
	struct dst_entry *dst;
	struct ipv6hdr *ip6h;
	struct tcphdr *th;

	/* a link-local address means nothing without its interface */
	if (dev != NULL && (ipv6_addr_type(&oip6h->saddr) & IPV6_ADDR_LINKLOCAL))
		fl6.flowi6_oif = dev->ifindex;
	dst = ip6_route_output(net, NULL, &fl6);
	if (dst->error != 0) {
		dst_release(dst);
		return;
	}
	nskb = alloc_skb(sizeof(*ip6h) + sizeof(*th) + LL_MAX_HEADER, GFP_ATOMIC);
	if (nskb == NULL) {
		dst_release(dst);
		return;
	}
	skb_reserve(nskb, LL_MAX_HEADER);
	skb_dst_set(nskb, dst);
	nskb->protocol = htons(ETH_P_IPV6);

	skb_reset_network_header(nskb);
	ip6h = skb_put_zero(nskb, sizeof(*ip6h));
	ip6_flow_hdr(ip6h, 0, 0);
	ip6h->hop_limit = ip6_dst_hoplimit(dst);
	ip6h->nexthdr = IPPROTO_TCP;
	ip6h->saddr = oip6h->daddr;
	ip6h->daddr = oip6h->saddr;

	skb_reset_transport_header(nskb);
	th = skb_put_zero(nskb, sizeof(*th));
	th->source = oth->dest;
	th->dest = oth->source;
	th->seq = seq;
	th->ack_seq = ack;
	th->doff = sizeof(*th) >> 2;
	th->rst = 1;
	th->ack = 1;
	th->check = ~tcp_v6_check(sizeof(*th), &ip6h->saddr, &ip6h->daddr, 0);
	nskb->ip_summed = CHECKSUM_PARTIAL;
	nskb->csum_start = (unsigned char *)th - nskb->head;
	nskb->csum_offset = offsetof(struct tcphdr, check);

	aod_send_own(net, nskb, true);	/* passes aod_hook_out6 */
}

/* IPv6, inbound: the same replies as aod_hook_in. */
static unsigned int
aod_hook_in6(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	struct aod_net *an = aod_pernet(state->net);
	const struct aod_profile *p;
	struct ipv6hdr *ip6h;
	struct tcphdr *th;
	int kind, tlen;

	kind = READ_ONCE(an->kind);
	if (kind <= AOD_EMU_FREEBSD || kind > AOD_EMU_MAX)
		return (NF_ACCEPT);
	p = &aod_profiles[kind];

	if (skb->pkt_type != PACKET_HOST ||
	    !pskb_may_pull(skb, sizeof(struct ipv6hdr) + sizeof(struct tcphdr)))
		return (NF_ACCEPT);
	ip6h = ipv6_hdr(skb);
	if (ip6h->version != 6 || ip6h->nexthdr != IPPROTO_TCP)
		return (NF_ACCEPT);
	th = (struct tcphdr *)(ip6h + 1);

	if (!th->syn && !th->fin && !th->rst && !th->ack && !th->psh &&
	    !th->urg && p->null_reply != AOD_NULL_LEAVE) {
		aod_tcp_reply6(state->net, state->in, ip6h, th,
		    p->null_reply == AOD_NULL_RSTACK_SEQ ? th->ack_seq : 0,
		    th->seq);
		return (NF_DROP);
	}

	if (p->rst_noack && !th->syn && !th->rst && !th->ack) {
		tlen = (int)ntohs(ip6h->payload_len) - (th->doff << 2);
		if (tlen < 0)
			tlen = 0;
		if (th->fin)
			tlen++;
		aod_tcp_reply6(state->net, state->in, ip6h, th, 0,
		    htonl(ntohl(th->seq) + tlen));
		return (NF_DROP);
	}

	if (th->syn && th->fin && !th->rst && !th->ack) {
		if (p->synfin_reply == AOD_SYNFIN_RSTACK)
			aod_tcp_reply6(state->net, state->in, ip6h, th, 0,
			    htonl(ntohl(th->seq) + 2));
		if (p->synfin_reply != AOD_SYNFIN_LEAVE)
			return (NF_DROP);
	}

	if (p->refuse_ts)
		aod_in_refuse_ts(skb, sizeof(struct ipv6hdr));
	return (NF_ACCEPT);
}

static const struct nf_hook_ops aod_hooks[] = {
	{
		.hook = aod_hook_out, .pf = NFPROTO_IPV4,
		.hooknum = NF_INET_LOCAL_OUT, .priority = NF_IP_PRI_LAST,
	},
	{
		.hook = aod_hook_pre, .pf = NFPROTO_IPV4,
		.hooknum = NF_INET_PRE_ROUTING,
		.priority = NF_IP_PRI_CONNTRACK - 1,
	},
	{
		.hook = aod_hook_in, .pf = NFPROTO_IPV4,
		.hooknum = NF_INET_LOCAL_IN, .priority = NF_IP_PRI_FIRST,
	},
	{
		.hook = aod_hook_out6, .pf = NFPROTO_IPV6,
		.hooknum = NF_INET_LOCAL_OUT, .priority = NF_IP6_PRI_LAST,
	},
	{
		.hook = aod_hook_pre6, .pf = NFPROTO_IPV6,
		.hooknum = NF_INET_PRE_ROUTING,
		.priority = NF_IP6_PRI_CONNTRACK - 1,
	},
	{
		.hook = aod_hook_in6, .pf = NFPROTO_IPV6,
		.hooknum = NF_INET_LOCAL_IN, .priority = NF_IP6_PRI_FIRST,
	},
	{
		.hook = aod_hook_post6, .pf = NFPROTO_IPV6,
		.hooknum = NF_INET_POST_ROUTING, .priority = NF_IP6_PRI_LAST,
	},
};

/* Runs for every namespace: at load for those that exist, later for new ones. */
static int __net_init
aod_net_init(struct net *net)
{
	struct aod_net *an = aod_pernet(net);
	int error, i;

	an->kind = AOD_EMU_OFF;
	an->saved_ts = an->saved_ecn = -1;
	atomic_set(&an->ipid, get_random_u32());
	spin_lock_init(&an->isn_lock);
	for (i = 0; i < 3; i++)
		INIT_LIST_HEAD(&an->isn_q[i]);
	an->isn_n = 0;
	an->isn_key[0] = get_random_u32();
	an->isn_key[1] = get_random_u32();
	/* zeroed memory is a table of empty rows */
	an->isn_tbl = kvcalloc(AOD_ISN_HASH, sizeof(*an->isn_tbl), GFP_KERNEL);
	if (an->isn_tbl == NULL)
		return (-ENOMEM);

	/* Same name as the 2001 version (net.inet.tcp.emu_kind there). */
	an->table = kzalloc(sizeof(*an->table), GFP_KERNEL);
	if (an->table == NULL) {
		error = -ENOMEM;
		goto fail_tbl;
	}
	an->table->procname = "tcp_emu_kind";
	an->table->mode = 0644;
	an->table->proc_handler = aod_sysctl_kind;
	an->table->extra1 = an;
	an->table->extra2 = net;
	an->sysctl = register_net_sysctl_sz(net, "net/ipv4", an->table, 1);
	if (an->sysctl == NULL) {
		error = -ENOMEM;
		goto fail_table;
	}
	error = nf_register_net_hooks(net, aod_hooks, ARRAY_SIZE(aod_hooks));
	if (error == 0)
		return (0);
	unregister_net_sysctl_table(an->sysctl);
fail_table:
	kfree(an->table);
fail_tbl:
	kvfree(an->isn_tbl);
	an->isn_tbl = NULL;
	return (error);
}

/* Runs for every namespace: when it goes away, and for all of them at unload. */
static void __net_exit
aod_net_exit(struct net *net)
{
	struct aod_net *an = aod_pernet(net);
	struct aod_conn *c;
	struct hlist_node *tmp;
	int i;

	unregister_net_sysctl_table(an->sysctl);
	kfree(an->table);
	nf_unregister_net_hooks(net, aod_hooks, ARRAY_SIZE(aod_hooks));
	/* let packets still inside the hooks finish before the table goes away */
	synchronize_net();
	aod_apply(net, an, AOD_EMU_OFF);
	for (i = 0; i < AOD_ISN_HASH; i++) {
		hlist_for_each_entry_safe(c, tmp, &an->isn_tbl[i], link) {
			hlist_del(&c->link);
			kfree(c);
		}
	}
	kvfree(an->isn_tbl);
	an->isn_tbl = NULL;
	an->isn_n = 0;
}

static struct pernet_operations aod_net_ops = {
	.init = aod_net_init,
	.exit = aod_net_exit,
	.id = &aod_net_id,
	.size = sizeof(struct aod_net),
};

static int __init
aod_init(void)
{
	return (register_pernet_subsys(&aod_net_ops));
}

static void __exit
aod_exit(void)
{
	unregister_pernet_subsys(&aod_net_ops);
}

module_init(aod_init);
module_exit(aod_exit);
MODULE_LICENSE("Dual BSD/GPL");
MODULE_DESCRIPTION("aod: Anti OS Detection, per network namespace");
