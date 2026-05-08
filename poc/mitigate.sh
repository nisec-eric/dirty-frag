#!/bin/bash
# ============================================================================
# Dirty Frag - Mitigation Script
#
# This script applies the recommended mitigations for the Dirty Frag
# vulnerability by blocking the three vulnerable kernel modules:
#   - esp4  (xfrm-ESP IPv4)
#   - esp6  (xfrm-ESP IPv6)
#   - rxrpc (RxRPC with rxkad)
#
# Usage: sudo bash mitigate.sh
#
# What this breaks: ESP-in-UDP IPsec tunnels and RxRPC connections.
#   Standard IPsec (ESP in transport/tunnel mode) may also be affected.
#   Most systems do not use these protocols in default configurations.
#
# Reference: https://github.com/V4bel/dirtyfrag
# ============================================================================

set -euo pipefail

echo "============================================"
echo "Dirty Frag Mitigation Script"
echo "============================================"
echo ""

# Check root
if [ "$(id -u)" -ne 0 ]; then
    echo "[!] This script must be run as root"
    exit 1
fi

# Step 1: Blacklist the vulnerable modules
echo "[*] Step 1: Blacklisting vulnerable modules (esp4, esp6, rxrpc)..."
cat > /etc/modprobe.d/dirtyfrag.conf << 'EOF'
# Dirty Frag mitigation
# Prevents loading of esp4, esp6, and rxrpc kernel modules
# These modules contain page-cache write vulnerabilities when processing
# skb frags from splice() in their in-place crypto paths.
#
# This blocks:
#   - xfrm-ESP Page-Cache Write (esp4/esp6)
#   - RxRPC Page-Cache Write (rxrpc)
#
# Remove this file after updating to a patched kernel.
blacklist esp4
blacklist esp6
blacklist rxrpc
install esp4 /bin/false
install esp6 /bin/false
install rxrpc /bin/false
EOF
echo "[+] Blacklist file created: /etc/modprobe.d/dirtyfrag.conf"

# Step 2: Unload modules if currently loaded
echo ""
echo "[*] Step 2: Attempting to unload vulnerable modules..."
for mod in esp4 esp6 rxrpc; do
    if lsmod | grep -q "^${mod}"; then
        if rmmod "$mod" 2>/dev/null; then
            echo "[+] Module $mod unloaded successfully"
        else
            echo "[!] Could not unload $mod (may be in use)"
            echo "[!] Module will be blocked on next reboot"
        fi
    else
        echo "[+] Module $mod is not currently loaded"
    fi
done

# Step 3: Update initramfs
echo ""
echo "[*] Step 3: Updating initramfs..."
if command -v update-initramfs &> /dev/null; then
    update-initramfs -u
    echo "[+] initramfs updated (Debian/Ubuntu)"
elif command -v dracut &> /dev/null; then
    dracut -f
    echo "[+] initramfs updated (RHEL/CentOS/Fedora)"
elif command -v mkinitcpio &> /dev/null; then
    mkinitcpio -P
    echo "[+] initramfs updated (Arch)"
else
    echo "[!] Could not determine initramfs update tool"
    echo "[!] Manually update initramfs for your distribution"
fi

# Step 4: Drop page cache to clear any potentially corrupted pages
echo ""
echo "[*] Step 4: Dropping page cache to clear potential corruption..."
echo 3 > /proc/sys/vm/drop_caches
echo "[+] Page cache dropped"

# Step 5: Verify mitigation
echo ""
echo "[*] Step 5: Verifying mitigation..."
echo ""

all_blocked=true
for mod in esp4 esp6 rxrpc; do
    if modprobe "$mod" 2>/dev/null; then
        echo "[!] WARNING: $mod module loaded despite blacklist!"
        echo "[!] The module may be compiled into the kernel (=y)"
        rmmod "$mod" 2>/dev/null || true
        all_blocked=false
    else
        echo "[+] $mod module is blocked (good)"
    fi
done

echo ""
echo "============================================"
if [ "$all_blocked" = true ]; then
    echo "Mitigation complete. All vulnerable modules blocked."
else
    echo "Mitigation partially applied. Some modules could not be blocked."
    echo "Check if modules are compiled into the kernel:"
    echo "  zgrep 'CONFIG_XFRM\\|CONFIG_RXRPC' /proc/config.gz"
fi
echo ""
echo "Next steps:"
echo "  1. Update kernel when distribution patches become available"
echo "  2. For containers: add seccomp profile blocking AF_RXRPC"
echo "  3. Reboot to ensure clean state"
echo ""
echo "Remove /etc/modprobe.d/dirtyfrag.conf after kernel update."
echo "============================================"
