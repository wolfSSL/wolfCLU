# configure.ac
#
# Copyright (C) 2006-2022 wolfSSL Inc.
# All rights reserved.
#
# This file is part of wolfssl command line utility.
#
#

#requires user to have AutoConf version 2.63 or greater.
AC_PREREQ([2.63])

AC_INIT([wolfclu], [0.2.0], [http://www.wolfssl.com])

#a helpful directory to keep clutter out of root
AC_CONFIG_AUX_DIR([build-aux])
AC_CONFIG_HEADERS([src/config.h])
AC_CANONICAL_HOST
AC_CANONICAL_BUILD

# The following sets CFLAGS to empty if unset on command line.  We do not
# want the default "-g -O2" that AC_PROG_CC sets automatically.
: ${CFLAGS=""}

AM_INIT_AUTOMAKE([1.14.1 -Wall -Werror -Wno-portability foreign tar-ustar subdir-objects no-define color-tests])

AC_ARG_PROGRAM
AC_DEFUN([PROTECT_AC_USE_SYSTEM_EXTENSIONS],
         [AX_SAVE_FLAGS
          AC_LANG_PUSH([C])
          AC_USE_SYSTEM_EXTENSIONS
          AC_LANG_POP([C])
          AX_RESTORE_FLAGS
          ])
#PROTECT_AC_USE_SYSTEM_EXTENSIONS

AC_CONFIG_MACRO_DIR([m4])

#requires user to have LibTool version 2.2 or greater
LT_PREREQ([2.2])
LT_INIT([disable-static],[win32-dll])
LT_LANG([C])

gl_VISIBILITY
AS_IF([ test -n "$CFLAG_VISIBILITY" ], [
       AM_CPPFLAGS="$AM_CPPFLAGS $CFLAG_VISIBILITY"
       CPPFLAGS="$CPPFLAGS $CFLAG_VISIBILITY"
       ])

#silent
m4_ifdef([AM_SILENT_RULES],[AM_SILENT_RULES([yes])])

# Checks for programs.
AC_PROG_AWK
AC_PROG_CC
AC_PROG_CC_C_O
AC_PROG_INSTALL
AC_PROG_LN_S
AC_PROG_MAKE_SET
AM_PROG_CC_C_O
AM_PATH_PYTHON([3.6],, [:])
AC_SUBST([PYTHON])
AM_CONDITIONAL([HAVE_PYTHON], [test "$PYTHON" != ":"])

OPTIMIZE_CFLAGS="-O2"

# Checks for headers/libraries
AC_CHECK_HEADERS([sys/time.h string.h termios.h unistd.h])
AC_CHECK_SIZEOF(long long, 8)
AC_CHECK_SIZEOF(long, 4)
AC_CHECK_FUNCS([gettimeofday memset alarm])
AC_FUNC_MALLOC
AC_TYPE_INT64_T

# Filesystem Build
ENABLED_FILESYSTEM_DEFAULT=yes
AC_ARG_ENABLE([filesystem],
    [AS_HELP_STRING([--enable-filesystem],[Enable Filesystem support (default: enabled)])],
    [ ENABLED_FILESYSTEM=$enableval ],
    [ ENABLED_FILESYSTEM=$ENABLED_FILESYSTEM_DEFAULT ]
    )

if test "$ENABLED_FILESYSTEM" = "no"
then
    AM_CFLAGS="$AM_CFLAGS -DWOLFCLU_NO_FILESYSTEM"
fi

# Manpages Build
ENABLED_MANPAGES_DEFAULT=yes
AC_ARG_ENABLE([manpages],
    [AS_HELP_STRING([--disable-manpages],[Disable manpage installation (default: enabled)])],
    [ ENABLED_MANPAGES=$enableval ],
    [ ENABLED_MANPAGES=$ENABLED_MANPAGES_DEFAULT ]
    )

AM_CONDITIONAL([ENABLE_MANPAGES], [test "x$ENABLED_MANPAGES" != "xno"])


#wolfssl
AC_MSG_CHECKING([for wolfSSL])
if test "x$prefix" = "xNONE"
then
    wcpath=$ac_default_prefix
else
    wcpath=$prefix
fi
AC_MSG_NOTICE([prefix ${prefix}])
WOLFSSL_URL="http://www.wolfssl.com/download.html"
AC_ARG_WITH(wolfssl,
  [AS_HELP_STRING([--with-wolfssl=PATH], [PATH to wolfssl install (default /usr/local)])],
  [
    if test "x$withval" != "xno" ; then
      if test -d "${withval}/lib" && test -d "${withval}/include"; then
        wcpath=${withval}
        LDFLAGS="$LDFLAGS -L${wcpath}/lib"
        AM_LDFLAGS="$AM_LDFLAGS -L${wcpath}/lib"
        CPPFLAGS="$CPPFLAGS -I${wcpath}/include"
        AM_CPPFLAGS="$AM_CPPFLAGS -I${wcpath}/include"
        # A static libwolfssl.a needs the libraries wolfssl.pc lists as private
        if test -f "${wcpath}/lib/pkgconfig/wolfssl.pc"; then
          LIBS="$LIBS `sed -n 's/^Libs.private://p' "${wcpath}/lib/pkgconfig/wolfssl.pc"`"
        fi
      else
        AC_MSG_ERROR([wolfSSL path error (${withval}): missing lib and include])
      fi
    fi
  ]
)


# wolfCLU requires libwolfssl.
AC_CHECK_LIB([wolfssl],[wolfCrypt_Init],,[AC_MSG_ERROR([libwolfssl is required and wasn't found on the system. It can be obtained from https://www.wolfssl.com/download.html/.])])

# since we have autoconf available, we can use wolfssl options header
AM_CFLAGS="$AM_CFLAGS -DHAVE_WOLFSSL_OPTIONS"

# check for some conditional functions
AC_CHECK_FUNC([wolfSSL_X509_CRL_print],
    [],
    [AM_CFLAGS="$AM_CFLAGS -DNO_WOLFSSL_CRL_PRINT"])
AC_CHECK_FUNC([wolfSSL_X509_REQ_print],
    [],
    [AM_CFLAGS="$AM_CFLAGS -DNO_WOLFSSL_REQ_PRINT"])
AC_CHECK_FUNC([wc_EncodeObjectId],
    [],
    [AM_CFLAGS="$AM_CFLAGS -DNO_WC_ENCODE_OBJECT_ID"])

# wolfCLU derives the public key of an ML-DSA private key (genkey writes it
# without one). That needs every wc_MlDsaKey call in wolfCLU_PKeyAddMlDsaPub
# to be built and linked in this wolfSSL, so probe all of them through the real
# headers. Taking the address keeps the link check honest under optimization.
AC_MSG_CHECKING([for the wc_MlDsaKey functions used to derive ML-DSA public keys])
# Function pointers are cast to a function pointer type, not to void*, which
# ISO C does not define and -Wpedantic -Werror rejects. A failed probe defines
# WOLFCLU_NO_MLDSA_DERIVE_PUB so wolfclu/clu_header_main.h does not turn
# derivation back on from WC_MLDSA_HAVE_MAKE_PUBLIC_KEY.
AC_LINK_IFELSE(
  [AC_LANG_PROGRAM([[#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/wc_mldsa.h>]],
                   [[void (*volatile fns[])(void) = {
    (void (*)(void))wc_MlDsaKey_Init,
    (void (*)(void))wc_MlDsaKey_PrivateKeyDecode,
    (void (*)(void))wc_MlDsaKey_MakePublicKey,
    (void (*)(void))wc_MlDsaKey_KeyToDer,
    (void (*)(void))wc_MlDsaKey_Free
};
(void)fns;]])],
  [AM_CFLAGS="$AM_CFLAGS -DWOLFCLU_HAVE_MLDSA_DERIVE_PUB"
   WOLFCLU_MLDSA_DERIVE=1
   AC_MSG_RESULT([yes])],
  [AM_CFLAGS="$AM_CFLAGS -DWOLFCLU_NO_MLDSA_DERIVE_PUB"
   WOLFCLU_MLDSA_DERIVE=0
   AC_MSG_RESULT([no])])
# the tests read this to know whether genkey ML-DSA keys must be derivable
AC_SUBST([WOLFCLU_MLDSA_DERIVE])


###############################################
#                                             #
#     Need a genKey check                     #
#                                             #
#     Need aes-cbc-[128][192][256] check      #
#     Need aes-ctr-[128][192][256] check      #
#     Need 3des-cbc-[056][112][168] check     #
#     Need Camellia-cbc-[128][192][256] check #
#                                             #
###############################################

# Checks for typedefs, structures, and compiler characteristics.
if test "$ac_cv_sizeof_long" = "8"; then
   AM_CFLAGS="$AM_CFLAGS -DSIZEOF_LONG=8"
else
    if test "$ac_cv_sizeof_long_long" = "8"; then
        AM_CFLAGS="$AM_CFLAGS -DSIZEOF_LONG_LONG=8"
    fi
fi


# Add Wall to CFLAGS
AX_HARDEN_CC_COMPILER_FLAGS
if test "$GCC" = "yes"
then
    AM_CFLAGS="$AM_CFLAGS -Wall -Wno-unused"

    if test "$ax_enable_debug" = "no"
    then
        AM_CFLAGS="$AM_CFLAGS $OPTIMIZE_CFLAGS"
    fi
fi

CREATE_HEX_VERSION
AC_SUBST([AM_CPPFLAGS])
AC_SUBST([AM_CFLAGS])
AC_SUBST([AM_LDFLAGS])

# FINAL
AC_CONFIG_FILES([Makefile
        wolfclu/version.h
        ])

#AX_CREATE_GENERIC_CONFIG
AX_AM_JOBSERVER([yes])

AC_OUTPUT()

# force make clean
echo "---"
echo "Running make clean..."
make clean >/dev/null 2>&1
echo


# output config summary
echo "---"
echo "Configuration summary for $PACKAGE_NAME version $VERSION"
echo ""
echo "   * Installation prefix:       $prefix"
echo "   * System type:               $host_vendor-$host_os"
echo "   * Host CPU:                  $host_cpu"
echo "   * C Compiler:                $CC_VERSION"
echo "   * C Flags:                   $CFLAGS"
echo "   * CPP Flags:                 $CPPFLAGS"
echo "   * LIB Flags:                 $LIB"
echo "   * Debug enabled:             $ax_enable_debug"
