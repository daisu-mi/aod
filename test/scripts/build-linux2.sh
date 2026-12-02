#!/bin/sh
# Usage: build-linux2.sh [load]
# Copies ../linux/{aod_linux.c,aod.h,Makefile} to the guest linux2
# (~/aod-parity/linux, or ~/$AOD_LINUX_DIR), builds the module there and
# prints the compiler's messages and the checksums. With "load" it also
# unloads the module that is loaded, if any, and loads the new one.
# Fails when the compiler prints a warning or an error about the source.
cd "$(dirname "$0")"
D=${AOD_LINUX_DIR:-aod-parity/linux}; T=./ssh-linux2.sh
O="-i id_vm -P 2224 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o IdentityAgent=none -o IdentitiesOnly=yes"
$T "mkdir -p ~/$D" || { echo "the guest linux2 does not answer" >&2; exit 1; }
scp -q $O ../linux/aod_linux.c ../linux/aod.h ../linux/Makefile "ubuntu@127.0.0.1:$D/" || exit 1
echo "# command (guest): make clean; make W=1   in ~/$D, kernel $($T 'uname -r')"
$T "cd ~/$D && make clean >/dev/null 2>&1; make W=1 2>&1" > /tmp/build-linux2.$$ 2>&1
# the two notes about the compiler and pahole versions come from the build system, not from the source
grep -v '^make\|^  [A-Z]* *\(\[M\]\)\? \|Skipping BTF\|^warning: the compiler differs\|^warning: pahole version differs\|The kernel was built\|You are using' /tmp/build-linux2.$$ > /tmp/build-linux2.$$.msg
n=$(grep -c . /tmp/build-linux2.$$.msg); cat /tmp/build-linux2.$$.msg; rm -f /tmp/build-linux2.$$ /tmp/build-linux2.$$.msg
echo "compiler messages about the source: $n lines"
$T "cd ~/$D && test -f aod_linux.ko && echo file srcversion \$(modinfo -F srcversion ./aod_linux.ko)" || { echo "no module was built" >&2; exit 1; }
[ "$n" = 0 ] || exit 1
if [ "$1" = load ]; then
  $T "cd ~/$D && { ! lsmod | grep -q '^aod_linux ' || sudo rmmod aod_linux; } && sudo insmod aod_linux.ko && lsmod | grep '^aod_linux ' && echo loaded srcversion \$(sudo cat /sys/module/aod_linux/srcversion) && sysctl net.ipv4.tcp_emu_kind" || exit 1
fi
