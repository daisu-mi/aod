# Build inside a FreeBSD 15.1 machine with /usr/src installed:
#   make && kldload ./aod.ko && sysctl net.inet.tcp.emu_kind=8
KMOD=	aod
SRCS=	aod.c
CFLAGS+=	-I${.CURDIR}/../common

# make AOD_ISN_MAX=8192 builds with another table size (default 15360)
.if defined(AOD_ISN_MAX)
CFLAGS+=	-DAOD_ISN_MAX=${AOD_ISN_MAX}
.endif

.include <bsd.kmod.mk>
