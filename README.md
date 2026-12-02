# aod — Anti OS Detection

A kernel module that makes a host answer OS fingerprinting tools as if it ran a
different operating system. There is one for FreeBSD and one for Linux.

The first version was a modified FreeBSD 4.3 kernel, described in a 2001 paper.
This repository holds a rewrite for FreeBSD 15.1 as a loadable module, and a
version for Linux built from the same personality table. The patch and source
tree of the old version were recovered later and are kept in `legacy/`.

| Directory | Contents |
|---|---|
| `freebsd/` | The module for FreeBSD 15.1 (`pfil(9)` hooks, no change to the kernel source) |
| `freebsd/jail/` | Giving each jail its own personality |
| `linux/` | The module for Linux (netfilter hooks; written against Linux 7.0) |
| `linux/lxc/` | Giving each container its own personality |
| `common/` | The personality definitions of the FreeBSD module (`linux/aod.h` holds the same personalities and fields for the Linux module) |
| `test/` | The scripts used for the measurements (`scripts/`) and their raw output (`results/`) |
| `legacy/` | The 2001 patch for FreeBSD 4.3, its source tree, and the WIT2001 paper and slides |

## What it does

One setting, `net.inet.tcp.emu_kind`, selects the personality. The numbers in
this section come from one run of the measurement procedure by the author on
1 December 2026, with the FreeBSD module of this repository on a FreeBSD
15.1 guest. The raw output is in
[`test/results/official-20261201b/`](test/results/official-20261201b/).

| `emu_kind` | Personality | Nmap 7.98 `-O`, IPv4 | Nmap 7.98 `-6 -O` | p0f 3.09b (outbound SYN, IPv4) |
|---|---|---|---|---|
| 0 | off | no exact match (first guess Android 4.0, 93%; then FreeBSD 12–13, 92%) | no match (guess: FreeBSD 12, 91%) | FreeBSD |
| 6 | Linux, as in the Nmap database | exact: Linux 4.15 – 5.19 | exact: Linux 4.19 | Linux 2.2.x-3.x |
| 7 | Linux, as measured on RHEL 9.9 | no exact match; first guess Linux 5.4 – 5.10 (97%) | exact: Linux 4.19 | Linux 2.2.x-3.x |
| 8 | Windows 11 | exact: Microsoft Windows 10 1703 or Windows 11 21H2 | exact: Microsoft Windows Vista, Windows 7 SP1, Windows Server 2008 R2 or Windows 8.1 | Windows NT kernel |

The percentage is the share of the points of a database entry that the
measured fingerprint matched; Nmap prints it with a guess. It is not a
probability. "Exact" means that Nmap printed the label without marking it as
a guess.

Personalities 7 and 8 were built after a real host and compared with it on
the same kind of test link: Red Hat Enterprise Linux 9.9 (kernel
5.14.0-741.20.1.el9_9) and a Windows 11 evaluation guest. Each was scanned
once with Nmap over each protocol.

| | Personality 7 and RHEL 9.9 | Personality 8 and Windows 11 |
|---|---|---|
| Nmap verdict, IPv4 | the same: no exact match, the same first guess (97%) | the same exact match |
| Tries Nmap made inside the run (it measures up to five times until a perfect match) | 5 and 5 | 1 and 1 |
| The twelve tests of the fingerprint whose values do not vary (OPS, WIN, ECN, T1–T7, U1, IE) | 12 of 12 the same | 12 of 12 the same |
| Nmap verdict, IPv6 | the same | the same |
| p0f signature, SYN and SYN/ACK, IPv4 and IPv6 | the same | the same |
| JA4T and JA4TS strings, IPv4 and IPv6 | the same | the same |
| TTL / hop limit | 64 and 64 | 128 and 128 |

Nmap finds no exact match for the real RHEL 9.9 host, and personality 7 gets
the same non-match. Personality 6 follows the database entry instead and is
an exact match.
Over IPv6 p0f labels every host "???". Its signatures also apply to IPv6,
but a segment with a nonzero flow label gets the flag `flow`, which no
signature in its database carries, and all IPv6 handshake segments here had
one. The signature strings were compared.

### Initial sequence numbers and IP ID

Under personalities 6, 7 and 8 the module also gives accepted connections
initial sequence numbers made in the way of the imitated system: a keyed hash
of the connection plus a clock (Linux: one count per 64 ns, as in its source;
Windows 11: one count per 3 microseconds, a value we chose to be close to the
growth of our guest). One hundred SYN probes from one source port:

| | growth per second, first to last | growth per second of single steps |
|---|---|---|
| personality 7 | 15,623,617 | 15,620,406 – 15,626,758 |
| RHEL 9.9 | 15,623,576 | 15,619,164 – 15,627,933 |
| personality 8 | 333,304 | 333,242 – 333,375 |
| Windows 11 | 378,236 | 276,061 – 4,127,600 |

The first step of the Windows 11 guest was 644,566, more than ten times its
largest other step; over its other 98 steps it grew by 338,177 per second
(276,061 to 397,826 step by step). Personality 8 makes no such first step
and grows evenly, so an observer who records the times can tell the two
apart.

The IP ID of one hundred echo replies grew by 3 to 104 (mean 58.4) per
reply under personality 7 and by 2 to 104 (mean 51.5) on RHEL 9.9; by exactly
1 under personality 8 and on Windows 11. The four figures are in
[`test/results/official-20261201b/figures/`](test/results/official-20261201b/figures/).

### How often Nmap settles on its first try

Two hundred runs of `nmap -O` each (counts of one series). Personality 6:
Linux 4.15 – 5.19 as an exact match on the first try in all 200; Nmap also
listed OpenWrt 21.02 (Linux 5.4) and MikroTik RouterOS 7.2 – 7.5 (Linux
5.6.3) in 152 runs, OpenWrt alone in 26, MikroTik alone in 3, Linux 6.0 in
one, and nothing further in 18. Personality 8: the same exact match in all
200, on the first try in 195 and on the second in 5. The real hosts were not
scanned 200 times.

### The personalities of 2001

Values 1 to 5 are the personalities of the 2001 version (FreeBSD, NetBSD,
Windows, Windows 2000, Cisco). They are kept for reference, and only in part:
1 passes packets unchanged; for 2 to 5 the module sets the TTL, the DF bit,
the IP ID step, fixed SYN and SYN/ACK windows, the reply to a segment without
flags and, where the later source tree has them, the SYN+FIN drop and echo reply
code 0. They were not part of the run above.

## Build and use

On FreeBSD 15.1 with the kernel sources in `/usr/src`:

```
cd freebsd
make
kldload ./aod.ko
sysctl net.inet.tcp.emu_kind=8
```

To stop: `sysctl net.inet.tcp.emu_kind=0`, then `kldunload aod`.

While personality 6 or 8 is active the module turns off per-connection TCP
timestamp offsets (`net.inet.tcp.ts_offset_per_conn`). The previous value is restored
when the personality is switched off or the module is unloaded.

The setting is kept per network stack. A jail with its own stack can have a
personality of its own, and can be kept from changing it; see
[`freebsd/jail/`](freebsd/jail/).

### Linux

With the kernel headers installed:

```
cd linux
make
insmod ./aod_linux.ko
sysctl -w net.ipv4.tcp_emu_kind=8
```

To stop: `sysctl -w net.ipv4.tcp_emu_kind=0`, then `rmmod aod_linux`.

While a personality is active the module changes `tcp_timestamps` and
`tcp_ecn` of the namespace, and puts them back afterwards. The setting is kept
per network namespace; see [`linux/lxc/`](linux/lxc/) for containers.

The Linux module shares the personality table. It was measured on
1 December 2026 in the same way as the FreeBSD module, with
`test/scripts/run-all-linux.sh`; the records are in
`test/results/official-20261202-linux/`. Scans of two FreeBSD jails, of a Linux
network namespace and of an LXC container, each with a setting of its own, are
in `test/results/official-20261202-jails/`,
`test/results/official-20261202-linux/netns/` and
`test/results/official-20261202-lxc/`. The tables above are those of the
FreeBSD module.

## How it works

Two hooks are registered on the IPv4 `pfil` head of each network stack and
two on the IPv6 head (on Linux, netfilter hooks in each network namespace).

- Outbound: TTL, DF, IP ID, the window of SYN and SYN/ACK, the order of TCP
  options, the timestamp option of the host's own SYN, the window scale value,
  the acknowledgment field of a bare RST, the code of an ICMP echo reply.
- Inbound: clears the ECN bits of a SYN, and answers or drops by itself some segments
  that the imitated system treats differently (for example no flags, or FIN,
  PSH or URG without ACK).
- Initial sequence numbers (personalities 6, 7 and 8, FreeBSD module): the
  stack keeps its own numbers. The module computes the number the imitated
  system would give, remembers the difference per connection, and applies it
  to every segment: sequence numbers on the way out, acknowledgment numbers
  and SACK blocks on the way in. The table holds 15,360 connections (about
  1.9 MiB when full; `make AOD_ISN_MAX=...` builds another size). A hook sees
  packets, not the state of the stack, so a reset or a FIN does not remove
  an entry; it marks the connection as over, and such entries are given up
  first when the table is full. A new SYN/ACK between the same addresses and
  ports gets a newly computed number.
- IPv6: the hop limit takes the place of the TTL, and the TCP handling is the
  same code, with the window values the real hosts use over IPv6. For
  personality 8: the window of a SYN/ACK is rounded to the IPv6 minimum
  segment size, an echo request with a nonzero code is answered with code 0,
  a solicited neighbor advertisement carries the override flag and the
  link-layer address, the acknowledgment field of a bare RST repeats its
  sequence field, and the pointer of a parameter problem message for an
  unrecognized next header is 40. For personalities 6 and 7: an echo request
  with a nonzero code is answered with that code, and TCP segments, ICMPv6
  errors and echo replies that would have flow label 0 get a label.

## Overhead

Measured in a QEMU/KVM guest against the host over a virtual link; medians
of five rounds (`test/results/official-20261201b/overhead/`). The connection
rate was measured with connections that were opened and reset at once.

| Condition | receive Gbit/s | send Gbit/s | connections/s | connect median µs | connect 99% µs | ping ms |
|---|---|---|---|---|---|---|
| IPv4, no module | 2.56 | 17.54 | 12079 | 55.8 | 110.2 | 0.106 |
| IPv4, loaded, off | 2.45 | 17.47 | 13240 | 55.7 | 106.1 | 0.108 |
| IPv4, 6 | 2.49 | 17.89 | 14590 | 50.0 | 105.9 | 0.105 |
| IPv4, 7 | 2.69 | 18.60 | 13958 | 52.7 | 127.2 | 0.106 |
| IPv4, 8 | 2.75 | 17.77 | 13814 | 54.1 | 105.4 | 0.105 |
| IPv6, no module | 2.51 | 17.91 | 11397 | 63.7 | 114.9 | 0.111 |
| IPv6, loaded, off | 2.56 | 17.87 | 14949 | 48.6 | 89.2 | 0.119 |
| IPv6, 6 | 2.50 | 18.71 | 13058 | 53.6 | 97.2 | 0.116 |
| IPv6, 7 | 2.71 | 17.51 | 12345 | 58.9 | 149.1 | 0.120 |
| IPv6, 8 | 2.56 | 17.11 | 13803 | 50.6 | 147.4 | 0.115 |

The medians with a personality lie on both sides of those without the
module. The ranges of the five rounds overlap those without the module in
every column, except that over IPv6, under personalities 6 and 8, all five
rounds had a higher connection rate than any round without the module. In
every round the condition without the module was measured first. These
numbers neither show nor exclude an overhead of the module.

DTrace timed the hook functions while 40,000 connections per condition were
opened and reset at once (`test/results/official-20261201b/hooktime/`). The
mean time of a call was 832 to 1,036 ns with the personality off and 1,057
to 1,295 ns with personality 6, 7 or 8. These times include the time taken
by the probes themselves; each condition was timed once. Connections that
close with FINs were not part of these measurements.

## Limitations

- Windows and options are shaped only on SYN and SYN/ACK segments. The TTL
  (or hop limit) and the IP ID are also set on later packets, but IPv4
  fragments and TSO bursts pass unchanged. Retransmission timing,
  congestion behaviour and everything above TCP remain FreeBSD's.
- Initial sequence numbers are imitated for connections on which the host
  sends a SYN/ACK, not for those it opens, and not under the 2001
  personalities. The hash is a simple mixing function, not a cryptographic
  one. The clock for Windows 11 was compared with one guest only, and that
  guest's numbers can be told from the personality's by their timing (see
  above). When the table of 15,360 connections is full and no entry can be
  given up, a new connection keeps FreeBSD's own numbers. A connection
  accepted under personality 6, 7 or 8 stops working when the module is
  unloaded.
- The IP IDs of TCP segments come from one counter per network stack.
- Over IPv6, TCP is shaped only when its header follows the IPv6 header
  directly.
- The window scale can be lowered, not raised.
- The comparison with real hosts covers one RHEL 9.9 guest and one Windows 11
  guest.
- The personality is fixed until changed by hand.
- A tool that looks beyond the fields listed above can tell the difference.

## Caution

This module changes how a host answers on the network. It is meant for research
and for defensive use on machines you operate. Try it in a virtual machine
first.

## Papers

- 宮本大輔, 大江将史, 木村泰司, 門林雄基, "OS Fingerprint 対策手法の実装と評価",
  4th Workshop on Internet Technology (WIT2001), pp. 17–25, 2001 (in Japanese).
  [`legacy/miyamoto-wit2001.pdf`](legacy/miyamoto-wit2001.pdf)
- D. Miyamoto, "Anti OS Fingerprinting, Revisited: A Loadable Kernel Module
  for FreeBSD and What Twenty-Five Years Changed", arXiv:2611.28651, 2026.
  <https://arxiv.org/abs/2611.28651> (covers the FreeBSD module on one
  network stack; version 2 describes the module and the measurements of this
  repository)

## Related

[aoi](https://github.com/daisu-mi/aoi) (Anti OS Intrusion) is the companion of
this module: it records what an intruder does on the host.

## Contact

Daisuke Miyamoto — daisuke [ at ] iplove.net

## License

`freebsd/`, `linux/`, `common/` and `test/` are under the BSD 2-Clause license; see `LICENSE`.
`legacy/` contains files from the FreeBSD 4.3 source tree with modifications;
each file carries its original license notice.

---

## 日本語の説明

2001 年ごろに作った OS fingerprint 対策(FreeBSD 4.3 のカーネルパッチ)を、
FreeBSD 15.1 で読み込めるカーネルモジュールに作り直したものです。

- `freebsd/` が FreeBSD 15.1 用のモジュールです。カーネルのソースは書き換えません。
- `freebsd/jail/` は、jail ごとに別の OS に見せる手順です。
- `linux/` が Linux 用のモジュール、`linux/lxc/` がコンテナごとに使う手順です。
- `legacy/` が 2001 年のパッチと、WIT2001 の論文、発表資料です。
- `sysctl net.inet.tcp.emu_kind=6` と `7` で Linux、`8` で Windows 11 に見せます。`0` で切ります。
- 6 は nmap のデータベースに合わせた Linux、7 は本物の RHEL 9.9 に合わせた Linux です。
- 7 は本物の RHEL 9.9 と、8 は本物の Windows 11 と、nmap、p0f、JA4T で同じ結果になることを、IPv4 と IPv6 で確かめています。
- 6、7、8 では、初期シーケンス番号も、その OS の作り方になります。本物の Windows 11 の番号とは、時刻を記録すれば見分けがつきます。
- 測定の記録は `test/results/official-20261201b/` にあります(2026 年 12 月 1 日)。
- Linux 用のモジュールの測定の記録は `test/results/official-20261202-linux/`、jail ごと、コンテナごとの走査の記録は `official-20261202-jails/` と `official-20261202-lxc/` にあります。
- 研究と防御のための道具です。まず仮想マシンで試してください。
