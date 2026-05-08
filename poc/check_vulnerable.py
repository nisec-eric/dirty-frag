#!/usr/bin/env python3
"""
Dirty Frag Vulnerability Check Script

Checks whether the current system is vulnerable to the Dirty Frag
kernel exploit by testing for the presence of the three vulnerable
kernel modules: esp4, esp6, and rxrpc.

Also checks for exploitation prerequisites:
  - xfrm-ESP: user namespace creation capability
  - RxRPC: rxrpc module availability and AF_RXRPC socket support
  - Target files: /usr/bin/su (SUID) and /etc/passwd (readable)

Usage: python3 check_vulnerable.py

Exit codes:
  0 - System appears VULNERABLE
  1 - System appears NOT VULNERABLE (modules blocked/unavailable)
"""

import socket
import sys
import os
import subprocess


def check_kernel_version():
    print(f"[*] Kernel: {os.uname().release}")
    try:
        with open('/proc/version', 'r') as f:
            print(f"    {f.read().strip()}")
    except Exception:
        pass


def check_module_status(mod_name):
    loaded = False
    try:
        with open('/proc/modules', 'r') as f:
            for line in f:
                if line.startswith(mod_name):
                    loaded = True
                    break
    except Exception:
        pass

    blacklisted = False
    modprobe_dirs = ['/etc/modprobe.d/', '/lib/modprobe.d/', '/run/modprobe.d/']
    for d in modprobe_dirs:
        if not os.path.isdir(d):
            continue
        for fn in os.listdir(d):
            fp = os.path.join(d, fn)
            try:
                with open(fp, 'r') as f:
                    content = f.read().lower()
                    if mod_name in content and ('blacklist' in content or 'install' in content):
                        blacklisted = True
            except Exception:
                continue

    return loaded, blacklisted


def check_vulnerable_modules():
    vulnerable = False
    for mod in ['esp4', 'esp6', 'rxrpc']:
        loaded, blacklisted = check_module_status(mod)
        status = ""
        if loaded:
            status = "LOADED ⚠️"
            vulnerable = True
        elif blacklisted:
            status = "BLACKLISTED ✓"
        else:
            try:
                result = subprocess.run(['modprobe', '-n', '-v', mod],
                                       capture_output=True, text=True, timeout=5)
                if result.returncode == 0:
                    status = "LOADABLE ⚠️"
                    vulnerable = True
                else:
                    status = "BLOCKED ✓"
            except Exception:
                status = "UNKNOWN"
        print(f"    {mod:8s}: {status}")
    return vulnerable


def check_user_namespace():
    try:
        pid = os.fork()
        if pid == 0:
            try:
                os.unshare(os.CLONE_NEWUSER)
                os._exit(0)
            except OSError:
                os._exit(1)
        _, status = os.waitpid(pid, 0)
        allowed = (os.WEXITSTATUS(status) == 0)
    except Exception:
        allowed = False

    if allowed:
        print("    ⚠️  User namespace creation ALLOWED — ESP variant exploitable")
    else:
        print("    ✓  User namespace creation BLOCKED — ESP variant not exploitable")
        print("       (RxRPC fallback may still work on Ubuntu)")
    return allowed


def check_af_rxrpc():
    try:
        s = socket.socket(socket.AF_RXRPC, socket.SOCK_DGRAM, 0)
        s.close()
        print("    ⚠️  AF_RXRPC socket available — RxRPC variant may be exploitable")
        return True
    except AttributeError:
        print("    ℹ️  AF_RXRPC not defined in Python — checking kernel support...")
        try:
            result = subprocess.run(
                ['python3', '-c',
                 'import ctypes, ctypes.util; '
                 'libc = ctypes.CDLL(ctypes.util.find_library("c")); '
                 's = libc.socket(33, 2, 0); '
                 'print("available" if s >= 0 else "unavailable"); '
                 'libc.close(s) if s >= 0 else None'],
                capture_output=True, text=True, timeout=5
            )
            if 'available' in result.stdout:
                print("    ⚠️  AF_RXRPC socket available — RxRPC variant may be exploitable")
                return True
        except Exception:
            pass
        print("    ✓  AF_RXRPC not available — RxRPC variant not exploitable")
        return False
    except OSError as e:
        if 'Address family not supported' in str(e) or 'Protocol not supported' in str(e):
            print("    ✓  AF_RXRPC not available — RxRPC variant not exploitable")
        else:
            print(f"    ?  AF_RXRPC check error: {e}")
        return False


def check_target_files():
    print("\n[*] Checking target files:")
    targets = {
        '/usr/bin/su': 'ESP variant (SUID binary overwrite)',
        '/etc/passwd': 'RxRPC variant (passwd field emptying)',
    }
    found = 0
    for path, usage in targets.items():
        try:
            stat = os.stat(path)
            readable = os.access(path, os.R_OK)
            suid = bool(stat.st_mode & 0o4000)
            details = []
            if readable:
                details.append("READABLE ⚠️")
            if suid:
                details.append("SUID ⚠️")
            print(f"    {path}: {', '.join(details) or 'NOT ACCESSIBLE'}")
            if readable:
                found += 1
        except FileNotFoundError:
            print(f"    {path}: NOT FOUND")
        except PermissionError:
            print(f"    {path}: NO ACCESS")
    return found


def main():
    print("=" * 60)
    print("Dirty Frag Vulnerability Check")
    print("=" * 60)

    check_kernel_version()

    print("\n[*] Checking vulnerable kernel modules:")
    modules_vulnerable = check_vulnerable_modules()

    print("\n[*] Checking user namespace creation (ESP variant prerequisite):")
    ns_allowed = check_user_namespace()

    print("\n[*] Checking AF_RXRPC socket (RxRPC variant prerequisite):")
    check_af_rxrpc()

    check_target_files()

    print()
    print("=" * 60)
    if modules_vulnerable:
        print("RESULT: ⚠️  SYSTEM APPEARS VULNERABLE")
        print()
        print("Recommended actions:")
        print("  1. Block vulnerable modules:")
        print('     sudo sh -c "printf \'install esp4 /bin/false\\ninstall esp6 /bin/false\\ninstall rxrpc /bin/false\\n\' > /etc/modprobe.d/dirtyfrag.conf"')
        print("     sudo rmmod esp4 esp6 rxrpc 2>/dev/null; true")
        print("  2. Update kernel when patches become available")
        print("  3. Drop page cache: sudo sh -c 'echo 3 > /proc/sys/vm/drop_caches'")
        sys.exit(0)
    else:
        print("RESULT: ✅ SYSTEM APPEARS PROTECTED")
        print("Vulnerable modules are not available or are blacklisted.")
        sys.exit(1)


if __name__ == "__main__":
    main()
