# Measurements

## `results/official-20261201b/`

One run of `scripts/run-all.sh` by the author on 1 December 2026, with the
FreeBSD module of this repository (the source and module hashes are in each
`environment.txt`). The tables and figures of the README, and of version 2 of
the arXiv report, come from it.

| Directory | Contents |
|---|---|
| `windows/`, `rhel/` | The real hosts (Windows 11 evaluation guest; RHEL 9.9): `nmap -O` and `nmap -6 -O` with `-d`, captures of three handshakes in each direction over IPv4 and IPv6, p0f logs, JA4T strings |
| `fp/` | The FreeBSD guest under settings 0, 6, 7 and 8: the same |
| `iss/` | Initial sequence numbers of 100 SYN/ACKs, from changing source ports (`-ports.csv`) and from one source port (`-fixed.csv`), with the captures |
| `ipid/` | IP ID of 100 SYN/ACKs, RSTs and echo replies |
| `figures/` | Each personality against the real host: initial sequence numbers (one source port) and IP ID (echo replies) |
| `tries/` | 200 runs of `nmap -O` under settings 6 and 8; `summary.txt` counts verdicts and tries |
| `overhead/` | iperf3 in both directions, connection rate, ping; five rounds, IPv4 and IPv6; `summary.txt` |
| `hooktime/` | DTrace output: calls, mean and distribution of the time in each hook function |
| `compare.txt` | Each personality against its real host, field by field |
| `run-all.log` | The log of the run |

In this copy the name of the probing host is replaced by `prober` and the
path of the working directory is removed; nothing else was changed.

## `results/official-20261202-linux/`

One run of `scripts/run-all-linux.sh` by the author on 1 December 2026, with
the Linux module of this repository (`linux/aod_linux.c`, `linux/aod.h`). The directories are
those of the FreeBSD run above (`fp/`, `iss/`, `ipid/`, `figures/`, `tries/`,
`overhead/`, `hooktime/`, `compare.txt`, `run-all.log`); the records of the
real hosts are those of `official-20261201b/` and are not repeated. Two
directories are added:

| Directory | Contents |
|---|---|
| `netns/` | A network namespace scanned with Nmap unset and set to 8, and the machine itself meanwhile, over IPv4 and IPv6 (`scripts/rescan-netns-linux.sh`) |
| `tests/` | The checks of `scripts/linux-parity-tests.sh` |

## `results/official-20261202-jails/`, `results/official-20261202-lxc/`

Nmap scans of two FreeBSD jails, each with its own network stack and its own
setting (`scripts/rescan-jails.sh`), and of an LXC container on the Linux
machine (`scripts/rescan-lxc-linux.sh`), first unset and then set, over IPv4
and IPv6. Beside each output are the command line and a reading of the
settings taken just before the scan.

In these three copies the name of the probing host is replaced by `prober`,
the path of the working directory is removed, and the checksums of files on
the machines that the scripts noted at the time are left out. The records of
the measurements are unchanged.

## `results/earlier/`

Output of earlier builds of the modules, kept as it was recorded
(`official-c687911/` is the run of 30 November 2026 with commit `c687911`).
The run above replaces it for settings 0, 6, 7 and 8. It also holds scans of the
2001 personalities, of jails and of the Linux module.

## `scripts/`

The scripts are a record of the method, not a portable test suite. They
assume a prober with test links that are not forwarded anywhere (FreeBSD
guest at 10.99.0.2, RHEL guest at 10.99.0.30, Windows guest at 10.99.0.10),
helpers `ssh-target.sh` and `ssh-rhel.sh` that run a command on a guest, and
`run-win.sh` that starts the Windows guest with a QEMU monitor socket. Adapt
those before use, and scan only hosts you operate.

| Script | What it does |
|---|---|
| `run-all.sh outdir` | the whole procedure, in order |
| `reference-windows.sh`, `reference-rhel.sh` | fingerprint a real host; `win-key.sh` and `win-type.py` type the commands into the Windows guest |
| `fingerprint.sh` | Nmap, p0f and JA4T for each setting of the FreeBSD guest |
| `ja4t-any.py` | JA4T and JA4TS strings from a capture, IPv4 or IPv6 (uses tshark) |
| `iss-sample.sh`, `ipid-sample.sh` | sample initial sequence numbers and IP IDs |
| `figures.sh`, `fig2001.py` | draw the four figures |
| `tries.sh` | repeat `nmap -O` and count the tries |
| `overhead.sh`, `conn.py`, `conn6.py`, `overhead-table.py` | throughput, connection rate, ping; medians |
| `hooktime.sh`, `hooktime.d` | time per hook call with DTrace |
| `analyze-nmap.py`, `compare.sh` | read the Nmap output and compare personality with real host |
