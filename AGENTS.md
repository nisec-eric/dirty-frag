# PROJECT KNOWLEDGE BASE

**Generated:** 2026-05-08
**Branch:** main

## OVERVIEW

Dirty Frag security research repository. Documents and analyzes a Linux kernel universal LPE vulnerability that chains xfrm-ESP Page-Cache Write and RxRPC Page-Cache Write to achieve root on all major distributions. Includes Chinese-language analysis reports, the official C PoC from V4bel/dirtyfrag, a vulnerability scanner, and mitigation script.

## STRUCTURE

```
.
├── docs/                    # Analysis reports (Chinese)
│   ├── analysis-report.md   # Comprehensive security analysis (598 lines, Chinese)
│   └── exploit-walkthrough.md # Detailed exploit walkthrough (1273 lines, Chinese)
├── poc/                     # Exploit code + tools
│   ├── exp.c                # Official PoC (1951 lines, from V4bel/dirtyfrag)
│   ├── dirty_frag_exp.py    # Python 3 reimplementation (878 lines)
│   ├── dirty_frag_exp.go    # Go reimplementation (1958 lines)
│   ├── check_vulnerable.py  # Vulnerability scanner
│   ├── mitigate.sh          # Module blacklist mitigation
│   └── README.md            # PoC usage guide (Chinese)
├── README.md                # GitHub front page (English)
└── AGENTS.md                # This file
```

## WHERE TO LOOK

| Task | Location | Notes |
|------|----------|-------|
| Understand the vulnerability | `docs/analysis-report.md` | Root cause, variants, affected versions, remediation |
| Read exploit mechanism | `docs/exploit-walkthrough.md` | Detailed ESP + RxRPC exploit flow analysis |
| Run the exploit | `poc/exp.c` | Official PoC, gcc -O0 -Wall -o exp exp.c -lutil |
| Run the exploit (Python) | `poc/dirty_frag_exp.py` | Python 3.10+, `python3 dirty_frag_exp.py` |
| Run the exploit (Go) | `poc/dirty_frag_exp.go` | Go 1.21+, `go run dirty_frag_exp.go` |
| Check if vulnerable | `poc/check_vulnerable.py` | Module status, namespace, socket checks |
| Mitigate | `poc/mitigate.sh` | Blacklist esp4/esp6/rxrpc modules |

## ANTI-PATTERNS (THIS PROJECT)

- **ESP variant requires user namespace**: `unshare(CLONE_NEWUSER | CLONE_NEWNET)` needed for XFRM SA registration (CAP_NET_ADMIN). On Ubuntu with AppArmor blocking unshare, RxRPC fallback is used.
- **RxRPC fcrypt brute-force**: The STORE value is `fcrypt_decrypt(C, K)`, not attacker-controlled directly. Must brute-force K in userspace (~18M/s). Only feasible when few bytes are constrained (e.g., /etc/passwd modification).
- **Chained ciphertext correction**: After splice A writes to /etc/passwd at offset 4, splice B at offset 6 sees modified bytes from A, not original. Must chain corrections: `Cb_actual = Pa[2:8] || Cb[6:8]`.
- **UDP encap routing**: `UDP_ENCAP_ESPINUDP` on port 4500 causes kernel to route packets to `xfrm4_udp_encap_rcv -> xfrm_input -> esp_input` instead of regular UDP queue.
- **AF_RXRPC autoload**: `socket(AF_RXRPC)` triggers `MODULE_ALIAS_NETPROTO(PF_RXRPC)` autoload of `rxrpc.ko` on Ubuntu.
- **XFRM_REPLAY_ESN_VAL.seq_hi = controlled 4 bytes**: The 4 bytes that get STOREd into page cache come from `seq_hi` in the SA's replay ESN state, set via XFRMA_REPLAY_ESN_VAL netlink attribute.
- **MSG_SPLICE_PAGES**: `splice_to_socket()` automatically sets this flag, causing page cache pages to be planted as-is into skb frags without copy.

## CONVENTIONS

- Analysis reports in Chinese (MD format)
- README in English with badges
- PoC is the official V4bel/dirtyfrag exp.c (unmodified)
- Tools (check/mitigate) follow the same pattern as the cve-2026-31431 project
- Git tags: `v1.0.x` format

## COMMANDS

```bash
# Build exploit (C)
gcc -O0 -Wall -o exp poc/exp.c -lutil

# Run exploit (C)
./exp
./exp --force-esp
./exp --force-rxrpc
DIRTYFRAG_VERBOSE=1 ./exp -v

# Run exploit (Python)
python3 poc/dirty_frag_exp.py
python3 poc/dirty_frag_exp.py --force-esp
python3 poc/dirty_frag_exp.py --force-rxrpc
python3 poc/dirty_frag_exp.py -v

# Run exploit (Go)
go run poc/dirty_frag_exp.go
go build -o dirty_frag_exp poc/dirty_frag_exp.go && ./dirty_frag_exp
./dirty_frag_exp -force-esp
./dirty_frag_exp -force-rxrpc
./dirty_frag_exp -v

# Check vulnerability
python3 poc/check_vulnerable.py

# Mitigate
sudo bash poc/mitigate.sh

# One-line mitigate
sudo sh -c "printf 'install esp4 /bin/false\ninstall esp6 /bin/false\ninstall rxrpc /bin/false\n' > /etc/modprobe.d/dirtyfrag.conf; rmmod esp4 esp6 rxrpc 2>/dev/null; true"
```

## NOTES

- The exp.c is 1951 lines of C covering both ESP and RxRPC paths plus fcrypt brute-force
- ESP variant writes 192 bytes (48 × 4B) of ELF shellcode to /usr/bin/su page cache
- RxRPC variant modifies /etc/passwd line 1 to empty the password field via PAM nullok
- No CVE assigned due to embargo being broken by third party
- Upstream ESP fix: commit f4c50a4034e62ab75f1d5cdd191dd5f9c77fdff4
- RxRPC fix: pending upstream (patch submitted to netdev)
