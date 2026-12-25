# see libs/mpy/ports/unix/Makefile

COPT += 

#SRC_MOD += hash.c modngu.c
#USER_C_MODULES += $(realpath ..)

PROG = ngu-micropython
NGU_INCL_CHACHA20POLY1305 ?= 1

MICROPY_SSL_AXTLS = 0
MICROPY_SSL_MBEDTLS = 1

# ngu.random holds mutable DRBG and source-check state.
MICROPY_PY_THREAD = 0
