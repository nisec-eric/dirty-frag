# Dirty Frag — Linux Kernel Universal LPE Research Repository

[![Severity: High](https://img.shields.io/badge/Severity-High-red)]()
[![CVE: Pending](https://img.shields.io/badge/CVE-Pending-orange)]()
[![Type: LPE](https://img.shields.io/badge/Type-Local%20Privilege%20Escalation-critical)]()
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> **A 100% reliable Linux local privilege escalation chaining two kernel vulnerabilities in the xfrm and RxRPC subsystems.**
>
> Two deterministic logic bugs in `esp4/esp6` and `rxrpc` — each exploiting the `frag` slot of `sk_buff` to perform in-place crypto on page-cache pages — combined to cover every major Linux distribution.

## ⚠️ Disclaimer

**All code and documentation in this repository is provided exclusively for authorized security research and educational purposes.**

Running exploit code against systems you do not own or have explicit written authorization to test is illegal. By using this repository, you accept full responsibility for your actions.

---

## Overview

| Field | Detail |
|---|---|
| **Name** | Dirty Frag |
| **CVE** | Pending (no CVE assigned due to broken embargo) |
| **Type** | Linux kernel local privilege escalation (LPE) / page-cache arbitrary write |
| **CVSS** | ~7.8 HIGH (estimated, same class as Copy Fail) |
| **CWE** | CWE-669 (Incorrect Resource Transfer Between Spheres) |
| **Components** | `net/ipv4/esp4.c`, `net/ipv6/esp6.c`, `net/rxrpc/rxkad.c` |
| **Variant 1** | xfrm-ESP Page-Cache Write — since commit `cac2661c53f3` (2017-01-17) |
| **Variant 2** | RxRPC Page-Cache Write — since commit `2dc334f1a63a` (2023-06) |
| **Effective lifetime** | ~9 years |
| **Fix (ESP)** | Upstream commit `f4c50a4034e62ab75f1d5cdd191dd5f9c77fdff4` |
| **Fix (RxRPC)** | Pending upstream |
| **Discoverer** | Hyunwoo Kim (@v4bel) |
| **Disclosure** | 2026-05-07 (embargo broken by third party) — [dirtyfrag.io](https://dirtyfrag.io) |

### Why Dirty Frag is different

| | Copy Fail (CVE-2026-31431) | Dirty Pipe (CVE-2022-0847) | **Dirty Frag** |
|---|---|---|---|
| Subsystem | `crypto/algif_aead` | `pipe_buffer` | **`xfrm/esp` + `rxrpc`** |
| Race condition | None | None | **None** |
| Mitigation bypass | N/A | N/A | **Bypasses Copy Fail's algif_aead blacklist** |
| Primitives chained | 1 (AF_ALG) | 1 (pipe) | **2 (ESP + RxRPC)** |
| Requires namespace | No | No | **ESP: Yes / RxRPC: No** |
| Reliability | 100% | ~100% | **100%, deterministic** |
| Affected window | 2017→2026 | 2020→2022 | **2017→2026 (9 years)** |
| On-disk modification | None | None | **None** |
| Cross-container | Yes | Yes | **Yes** |

---

## Repository Structure

```
.
├── README.md                          ← You are here
├── LICENSE                            ← MIT
├── .gitignore
├── docs/
│   ├── analysis-report.md             ← Comprehensive security analysis (Chinese)
│   └── exploit-walkthrough.md         ← Detailed exploit mechanism walkthrough (Chinese)
└── poc/
    ├── README.md                      ← PoC usage guide (Chinese)
    ├── exp.c                          ← Official PoC from V4bel/dirtyfrag
    ├── dirty_frag_exp.py              ← Python 3 reimplementation
    ├── dirty_frag_exp.go              ← Go reimplementation
    ├── check_vulnerable.py            ← Vulnerability scanner
    └── mitigate.sh                    ← One-click mitigation script
```

---

## Quick Start

### 1. Check if your system is vulnerable

```bash
python3 poc/check_vulnerable.py
```

### 2. Apply mitigation (no reboot required)

```bash
# One-line mitigation (blocks vulnerable kernel modules)
sudo sh -c "printf 'install esp4 /bin/false\ninstall esp6 /bin/false\ninstall rxrpc /bin/false\n' > /etc/modprobe.d/dirtyfrag.conf; rmmod esp4 esp6 rxrpc 2>/dev/null; true"
```

This blacklists the three vulnerable kernel modules — `esp4`, `esp6`, and `rxrpc`.

### 3. Patch properly — upgrade your kernel

```bash
# Debian/Ubuntu
sudo apt update && sudo apt upgrade linux-image-*

# RHEL/CentOS/Fedora
sudo dnf update kernel

# Reboot into patched kernel
sudo reboot
```

### 4. Verify

```bash
python3 poc/check_vulnerable.py
# Exit code 1 = protected ✓
```

---

## PoC Exploit

> **WARNING: Run only on systems you own or have authorization to test.**

The official PoC from [V4bel/dirtyfrag](https://github.com/V4bel/dirtyfrag) is a single C file that chains both variants:

```bash
# Build and run (C)
git clone https://github.com/V4bel/dirtyfrag.git && cd dirtyfrag
gcc -O0 -Wall -o exp exp.c -lutil && ./exp

# Or use the copy in this repo
gcc -O0 -Wall -o exp poc/exp.c -lutil && ./exp

# Force a specific variant
./exp --force-esp      # Only attempt xfrm-ESP path
./exp --force-rxrpc    # Only attempt RxRPC path
./exp --verbose        # Verbose output

# Python 3 (3.10+)
python3 poc/dirty_frag_exp.py
python3 poc/dirty_frag_exp.py --force-rxrpc -v

# Go (1.21+)
go run poc/dirty_frag_exp.go
go build -o dirty_frag_exp poc/dirty_frag_exp.go && ./dirty_frag_exp -force-esp
```

### How it works

```
┌─────────────────────────────────────────────────────────────┐
│                  Dirty Frag Exploit Chain                    │
│                "Two Bugs, Every Distro, Root"               │
└─────────────────────────────────────────────────────────────┘

  [Unprivileged Local User] (uid=1000, no special capabilities)
       │
       │  STAGE 1: Try ESP variant (needs user namespace)
       ├───────────────────────────────────────────────────
       │  unshare(CLONE_NEWUSER | CLONE_NEWNET)
       │       │
       │       ├─ Register 48 XFRM SAs (each with controlled seq_hi)
       │       ├─ For each SA: splice(/usr/bin/su → pipe → UDP socket)
       │       │  → Page cache page of /usr/bin/su planted into skb frag
       │       │  → esp_input() skips skb_cow_data()
       │       │  → authencesn scratch write: 4 bytes → page cache
       │       │  → 48 × 4B = 192B ELF shellcode written
       │       │
       │       └─ Success? → execve("/usr/bin/su") → root shell
       │
       │  STAGE 2: Fall back to RxRPC (no namespace needed)
       ├───────────────────────────────────────────────────
       │  Open /etc/passwd, read ciphertexts at offsets 4/6/8
       │       │
       │       ├─ Brute-force fcrypt keys in userspace
       │       ├─ 3 × splice triggers: /etc/passwd → pipe → AF_RXRPC
       │       │  → Page cache page of /etc/passwd in skb frag
       │       │  → rxkad_verify_packet_1(): pcbc(fcrypt) in-place
       │       │  → 8-byte STORE at each position
       │       │  → "root:x:0:0:..." → "root::0:0:GGGGGG:..."
       │       │
       │       └─ execve("/usr/bin/su") → PAM nullok → root shell
       │
       ▼
  ╔═══════════════════════╗
  ║   ROOT ACCESS GRANTED ║
  ╚═══════════════════════╝
```

---

## Documentation

### 📄 [Security Analysis Report](docs/analysis-report.md)

Full vulnerability assessment covering:
- Technical root cause of both xfrm-ESP and RxRPC variants
- The shared frag page-cache write bug class
- Affected versions and distribution patch status
- Remediation for bare-metal Linux, Kubernetes, Docker
- Detection and monitoring guidance
- Disclosure timeline

### 📄 [Exploit Walkthrough](docs/exploit-walkthrough.md)

Detailed exploit mechanism analysis covering:
- xfrm-ESP variant: XFRM SA registration, UDP encapsulation, splice trigger
- RxRPC variant: fcrypt brute-force, key registration, CHALLENGE/RESPONSE flow
- Chaining strategy: covering blind spots across distributions
- Payload analysis (192-byte ELF shellcode, /etc/passwd modification)
- Kernel code path analysis (esp_input → authencesn, rxkad_verify_packet_1)

---

## Impact by Environment

| Environment | Risk | Why |
|---|---|---|
| Multi-tenant Linux hosts | 🔴 High | Any user → root |
| Kubernetes / containers | 🔴 High | Shared page cache → container escape |
| CI runners (self-hosted) | 🔴 High | Malicious PR → runner root |
| Cloud SaaS (user code) | 🔴 High | Tenant → host root |
| Ubuntu (AppArmor blocks unshare) | 🔴 High | RxRPC fallback still works |
| Standard servers | 🟡 Medium | Chains with web RCE / stolen creds |
| Single-user laptops | 🟢 Low | Already the only user |

---

## Key References

- [dirtyfrag.io](https://dirtyfrag.io) — Official vulnerability page (redirects to GitHub)
- [V4bel/dirtyfrag](https://github.com/V4bel/dirtyfrag) — Official PoC repository
- [oss-security disclosure](https://www.openwall.com/lists/oss-security/2026/05/07/8) — Mailing list announcement
- [Upstream ESP fix (commit f4c50a40)](https://git.kernel.org/pub/scm/linux/kernel/git/netdev/net.git/commit/?id=f4c50a4034e62ab75f1d5cdd191dd5f9c77fdff4)
- [RxRPC patch submission](https://lore.kernel.org/all/afKV2zGR6rrelPC7@v4bel/)
- [LWN coverage](https://lwn.net/Articles/1071719/) — Dirty Frag: a zero-day universal Linux LPE
- [CloudLinux advisory](https://blog.cloudlinux.com/dirty-frag-mitigation-and-kernel-update)
- [AlmaLinux advisory](https://almalinux.org/blog/2026-05-07-dirty-frag/)
- Related: [Copy Fail (CVE-2026-31431)](https://copy.fail/) — Same bug class, different subsystem

---

## Contributing

Contributions welcome:

- Additional PoC implementations (Python, Go, Rust)
- Distribution-specific test results
- Detection rules (Snort, Suricata, YARA, Sigma)
- Translations of documentation

Please open an issue or pull request.

## License

[MIT](LICENSE) — Use responsibly.
