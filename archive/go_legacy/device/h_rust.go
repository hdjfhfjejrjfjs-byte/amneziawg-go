package device

/*
#cgo CFLAGS: -I${SRCDIR}/../../../rust/include
#cgo darwin,!ios,arm64 LDFLAGS: ${SRCDIR}/../../../rust/target/aarch64-apple-darwin/release/libhiddify_rs.a -framework Security
#cgo darwin,!ios,amd64 LDFLAGS: ${SRCDIR}/../../../rust/target/x86_64-apple-darwin/release/libhiddify_rs.a -framework Security
#cgo ios,arm64,!iossimulator LDFLAGS: ${SRCDIR}/../../../rust/target/aarch64-apple-ios/release/libhiddify_rs.a -framework Security
#cgo ios,arm64,iossimulator LDFLAGS: ${SRCDIR}/../../../rust/target/aarch64-apple-ios-sim/release/libhiddify_rs.a -framework Security
#cgo ios,amd64 LDFLAGS: ${SRCDIR}/../../../rust/target/x86_64-apple-ios/release/libhiddify_rs.a -framework Security
#cgo linux,amd64 LDFLAGS: ${SRCDIR}/../../../rust/target/x86_64-unknown-linux-gnu/release/libhiddify_rs.a -lm -ldl -lpthread
#cgo linux,arm64 LDFLAGS: ${SRCDIR}/../../../rust/target/aarch64-unknown-linux-gnu/release/libhiddify_rs.a -lm -ldl -lpthread
#cgo windows,amd64 LDFLAGS: ${SRCDIR}/../../../rust/target/x86_64-pc-windows-gnu/release/libhiddify_rs.a -lws2_32 -lbcrypt -luserenv -lntdll
#include "hiddify_rs.h"
*/
import "C"

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/crypto/blake2s"
)

// QUIC version 1 Initial packets (RFC 9000, RFC 9001), AmneziaWG obfuscation chain,
// WireGuard cookie MAC/XChaCha20-Poly1305 state, AllowedIPs radix trie, and
// Noise BLAKE2s HKDF / X25519 helpers backed by Rust (libhiddify_rs, crate hiddify-wg).

const quicMinInitialSize = 1200

func rsTakeBytes(buf C.HiddifyBuf) []byte {
	if buf.ptr == nil || buf.len == 0 {
		return nil
	}
	defer C.hiddify_rs_buf_free(buf)
	return C.GoBytes(unsafe.Pointer(buf.ptr), C.int(buf.len))
}

func rsTakeError(buf C.HiddifyBuf, fallback string) error {
	msg := string(rsTakeBytes(buf))
	if msg == "" {
		msg = fallback
	}
	return errors.New(msg)
}

func rsBytesPtr(b []byte) (*C.uint8_t, C.size_t) {
	if len(b) == 0 {
		return nil, 0
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0])), C.size_t(len(b))
}

// --- QUIC Initial helpers ---

func quicInitialPackets(sni string, count int) ([][]byte, error) {
	if count <= 0 {
		return nil, nil
	}
	var p *C.uint8_t
	if len(sni) > 0 {
		p = (*C.uint8_t)(unsafe.Pointer(unsafe.StringData(sni)))
	}
	var oBuf, oErr C.HiddifyBuf
	if C.hiddify_quic_initial_packets(p, C.size_t(len(sni)), C.ptrdiff_t(count), &oBuf, &oErr) != 0 {
		return nil, rsTakeError(oErr, "QUIC Initial failed")
	}
	raw := rsTakeBytes(oBuf)
	if len(raw) < 4 {
		return nil, errors.New("QUIC Initial: empty result")
	}
	n := int(binary.NativeEndian.Uint32(raw))
	raw = raw[4:]
	packets := make([][]byte, 0, n)
	for i := 0; i < n; i++ {
		size := int(binary.NativeEndian.Uint32(raw))
		packets = append(packets, append([]byte(nil), raw[4:4+size]...))
		raw = raw[4+size:]
	}
	return packets, nil
}

type quicKeys struct {
	key, iv, hp []byte
}

func quicClientInitialKeys(destinationID []byte) quicKeys {
	p, l := rsBytesPtr(destinationID)
	keys := quicKeys{key: make([]byte, 16), iv: make([]byte, 12), hp: make([]byte, 16)}
	C.hiddify_quic_client_initial_keys(p, l,
		(*C.uint8_t)(unsafe.Pointer(&keys.key[0])),
		(*C.uint8_t)(unsafe.Pointer(&keys.iv[0])),
		(*C.uint8_t)(unsafe.Pointer(&keys.hp[0])))
	return keys
}

func quicHeaderMask(hp []byte, sample []byte) ([]byte, error) {
	hpp, hpl := rsBytesPtr(hp)
	sp, sl := rsBytesPtr(sample)
	mask := make([]byte, 16)
	var oErr C.HiddifyBuf
	if C.hiddify_quic_header_mask(hpp, hpl, sp, sl, (*C.uint8_t)(unsafe.Pointer(&mask[0])), &oErr) != 0 {
		return nil, rsTakeError(oErr, "crypto/aes: invalid key size")
	}
	return mask, nil
}

// --- AmneziaWG ObfChain (replaces obf*.go & h_obf_quic.go) ---

type obfChain struct {
	Spec   string
	handle C.uintptr_t
}

func freeObfHandle(h C.uintptr_t) {
	if h != 0 {
		C.hiddify_wg_obf_free(h)
	}
}

func newObfChain(spec string) (*obfChain, error) {
	var p *C.uint8_t
	if len(spec) > 0 {
		p = (*C.uint8_t)(unsafe.Pointer(unsafe.StringData(spec)))
	}
	var handle C.uintptr_t
	var oErr C.HiddifyBuf
	if C.hiddify_wg_obf_parse(p, C.size_t(len(spec)), &handle, &oErr) != 0 {
		return nil, rsTakeError(oErr, "failed to parse obf chain")
	}
	if handle == 0 {
		return nil, nil
	}
	c := &obfChain{Spec: spec, handle: handle}
	runtime.AddCleanup(c, freeObfHandle, handle)
	return c, nil
}

func (c *obfChain) Obfuscate(dst, src []byte) {
	dp, dl := rsBytesPtr(dst)
	sp, sl := rsBytesPtr(src)
	C.hiddify_wg_obf_obfuscate(c.handle, dp, dl, sp, sl, C.uint32_t(time.Now().Unix()))
	runtime.KeepAlive(c)
}

func (c *obfChain) Deobfuscate(dst, src []byte) bool {
	dp, dl := rsBytesPtr(dst)
	sp, sl := rsBytesPtr(src)
	ok := C.hiddify_wg_obf_deobfuscate(c.handle, dp, dl, sp, sl) != 0
	runtime.KeepAlive(c)
	return ok
}

func (c *obfChain) ObfuscatedLen(n int) int {
	if n < 0 {
		n = 0
	}
	res := int(C.hiddify_wg_obf_len(c.handle, C.size_t(n)))
	runtime.KeepAlive(c)
	return res
}

func (c *obfChain) DeobfuscatedLen(n int) int {
	if n < 0 {
		n = 0
	}
	res := int(C.hiddify_wg_obf_deobf_len(c.handle, C.size_t(n)))
	runtime.KeepAlive(c)
	return res
}

// --- CookieChecker & CookieGenerator (replaces cookie.go) ---

type rsCookieCheckerCore struct {
	handle C.uintptr_t
}

func freeCookieChecker(h C.uintptr_t) {
	if h != 0 {
		C.hiddify_wg_cookie_checker_free(h)
	}
}

type CookieChecker struct {
	sync.RWMutex
	core *rsCookieCheckerCore
}

func (st *CookieChecker) ensureCoreLocked() *rsCookieCheckerCore {
	if st.core == nil {
		h := C.hiddify_wg_cookie_checker_new()
		c := &rsCookieCheckerCore{handle: h}
		runtime.AddCleanup(c, freeCookieChecker, h)
		st.core = c
	}
	return st.core
}

func (st *CookieChecker) Init(pk NoisePublicKey) {
	st.Lock()
	defer st.Unlock()
	c := st.ensureCoreLocked()
	C.hiddify_wg_cookie_checker_init(c.handle, (*C.uint8_t)(unsafe.Pointer(&pk[0])))
	runtime.KeepAlive(c)
}

func (st *CookieChecker) CheckMAC1(msg []byte) bool {
	st.RLock()
	defer st.RUnlock()
	if st.core == nil {
		return false
	}
	mp, ml := rsBytesPtr(msg)
	ok := C.hiddify_wg_cookie_checker_check_mac1(st.core.handle, mp, ml) != 0
	runtime.KeepAlive(st.core)
	return ok
}

func (st *CookieChecker) CheckMAC2(msg, src []byte) bool {
	st.RLock()
	defer st.RUnlock()
	if st.core == nil {
		return false
	}
	mp, ml := rsBytesPtr(msg)
	sp, sl := rsBytesPtr(src)
	ok := C.hiddify_wg_cookie_checker_check_mac2(st.core.handle, mp, ml, sp, sl, C.int64_t(time.Now().UnixNano())) != 0
	runtime.KeepAlive(st.core)
	return ok
}

func (st *CookieChecker) CreateReply(
	msg []byte,
	recv uint32,
	src []byte,
	msgType uint32,
) (*MessageCookieReply, error) {
	st.Lock()
	defer st.Unlock()
	c := st.ensureCoreLocked()
	mp, ml := rsBytesPtr(msg)
	sp, sl := rsBytesPtr(src)
	reply := new(MessageCookieReply)
	reply.Type = msgType
	reply.Receiver = recv
	var oErr C.HiddifyBuf
	rc := C.hiddify_wg_cookie_checker_create_reply(
		c.handle, mp, ml, sp, sl, C.int64_t(time.Now().UnixNano()),
		(*C.uint8_t)(unsafe.Pointer(&reply.Nonce[0])),
		(*C.uint8_t)(unsafe.Pointer(&reply.Cookie[0])),
		&oErr,
	)
	runtime.KeepAlive(c)
	if rc != 0 {
		return nil, rsTakeError(oErr, "create cookie reply failed")
	}
	return reply, nil
}

type rsCookieGenCore struct {
	handle C.uintptr_t
}

func freeCookieGen(h C.uintptr_t) {
	if h != 0 {
		C.hiddify_wg_cookie_gen_free(h)
	}
}

type CookieGenerator struct {
	sync.RWMutex
	core *rsCookieGenCore
}

func (st *CookieGenerator) ensureCoreLocked() *rsCookieGenCore {
	if st.core == nil {
		h := C.hiddify_wg_cookie_gen_new()
		c := &rsCookieGenCore{handle: h}
		runtime.AddCleanup(c, freeCookieGen, h)
		st.core = c
	}
	return st.core
}

func (st *CookieGenerator) Init(pk NoisePublicKey) {
	st.Lock()
	defer st.Unlock()
	c := st.ensureCoreLocked()
	C.hiddify_wg_cookie_gen_init(c.handle, (*C.uint8_t)(unsafe.Pointer(&pk[0])))
	runtime.KeepAlive(c)
}

func (st *CookieGenerator) ConsumeReply(msg *MessageCookieReply) bool {
	st.Lock()
	defer st.Unlock()
	if st.core == nil {
		return false
	}
	ok := C.hiddify_wg_cookie_gen_consume_reply(
		st.core.handle,
		(*C.uint8_t)(unsafe.Pointer(&msg.Nonce[0])),
		(*C.uint8_t)(unsafe.Pointer(&msg.Cookie[0])),
		C.int64_t(time.Now().UnixNano()),
	) != 0
	runtime.KeepAlive(st.core)
	return ok
}

func (st *CookieGenerator) AddMacs(msg []byte) {
	st.Lock()
	defer st.Unlock()
	c := st.ensureCoreLocked()
	mp, ml := rsBytesPtr(msg)
	C.hiddify_wg_cookie_gen_add_macs(c.handle, mp, ml, C.int64_t(time.Now().UnixNano()))
	runtime.KeepAlive(c)
}

// --- AllowedIPs Radix Trie (replaces allowedips.go) ---

type rsAllowedIPsCore struct {
	handle C.uintptr_t
}

func freeAllowedIPs(h C.uintptr_t) {
	if h != 0 {
		C.hiddify_wg_allowedips_free(h)
	}
}

type AllowedIPs struct {
	mutex      sync.RWMutex
	core       *rsAllowedIPsCore
	peerToID   map[*Peer]uint64
	idToPeer   map[uint64]*Peer
	nextPeerID uint64
}

func (table *AllowedIPs) ensureCoreLocked() *rsAllowedIPsCore {
	if table.core == nil {
		h := C.hiddify_wg_allowedips_new()
		c := &rsAllowedIPsCore{handle: h}
		runtime.AddCleanup(c, freeAllowedIPs, h)
		table.core = c
		table.peerToID = make(map[*Peer]uint64)
		table.idToPeer = make(map[uint64]*Peer)
		table.nextPeerID = 1
	}
	return table.core
}

func (table *AllowedIPs) getOrAllocPeerIDLocked(peer *Peer) uint64 {
	if peer == nil {
		return 0
	}
	if id, ok := table.peerToID[peer]; ok {
		return id
	}
	id := table.nextPeerID
	table.nextPeerID++
	table.peerToID[peer] = id
	table.idToPeer[id] = peer
	return id
}

func (table *AllowedIPs) EntriesForPeer(peer *Peer, cb func(prefix netip.Prefix) bool) {
	table.mutex.RLock()
	defer table.mutex.RUnlock()
	if table.core == nil || peer == nil {
		return
	}
	id, ok := table.peerToID[peer]
	if !ok {
		return
	}
	var out C.HiddifyBuf
	C.hiddify_wg_allowedips_entries_for_peer(table.core.handle, C.uint64_t(id), &out)
	runtime.KeepAlive(table.core)
	raw := rsTakeBytes(out)
	for off := 0; off+18 <= len(raw); off += 18 {
		isV6 := raw[off] != 0
		cidr := int(raw[off+1])
		var addr netip.Addr
		if isV6 {
			var b [16]byte
			copy(b[:], raw[off+2:off+18])
			addr = netip.AddrFrom16(b)
		} else {
			var b [4]byte
			copy(b[:], raw[off+2:off+6])
			addr = netip.AddrFrom4(b)
		}
		if !cb(netip.PrefixFrom(addr, cidr)) {
			return
		}
	}
}

func (table *AllowedIPs) Remove(prefix netip.Prefix, peer *Peer) {
	table.mutex.Lock()
	defer table.mutex.Unlock()
	var ipBytes []byte
	if prefix.Addr().Is6() {
		a := prefix.Addr().As16()
		ipBytes = a[:]
	} else if prefix.Addr().Is4() {
		a := prefix.Addr().As4()
		ipBytes = a[:]
	} else {
		panic(errors.New("removing unknown address type"))
	}
	if table.core == nil || peer == nil {
		return
	}
	id, ok := table.peerToID[peer]
	if !ok {
		return
	}
	p, l := rsBytesPtr(ipBytes)
	C.hiddify_wg_allowedips_remove(table.core.handle, p, l, C.uint8_t(prefix.Bits()), C.uint64_t(id))
	runtime.KeepAlive(table.core)
}

func (table *AllowedIPs) RemoveByPeer(peer *Peer) {
	table.mutex.Lock()
	defer table.mutex.Unlock()
	if table.core == nil || peer == nil {
		return
	}
	id, ok := table.peerToID[peer]
	if !ok {
		return
	}
	C.hiddify_wg_allowedips_remove_by_peer(table.core.handle, C.uint64_t(id))
	runtime.KeepAlive(table.core)
	delete(table.peerToID, peer)
	delete(table.idToPeer, id)
}

func (table *AllowedIPs) Insert(prefix netip.Prefix, peer *Peer) {
	table.mutex.Lock()
	defer table.mutex.Unlock()
	var ipBytes []byte
	if prefix.Addr().Is6() {
		a := prefix.Addr().As16()
		ipBytes = a[:]
	} else if prefix.Addr().Is4() {
		a := prefix.Addr().As4()
		ipBytes = a[:]
	} else {
		panic(errors.New("inserting unknown address type"))
	}
	c := table.ensureCoreLocked()
	id := table.getOrAllocPeerIDLocked(peer)
	p, l := rsBytesPtr(ipBytes)
	C.hiddify_wg_allowedips_insert(c.handle, p, l, C.uint8_t(prefix.Bits()), C.uint64_t(id))
	runtime.KeepAlive(c)
}

func (table *AllowedIPs) Lookup(ip []byte) *Peer {
	table.mutex.RLock()
	defer table.mutex.RUnlock()
	if len(ip) != net.IPv4len && len(ip) != net.IPv6len {
		panic(errors.New("looking up unknown address type"))
	}
	if table.core == nil {
		return nil
	}
	p, l := rsBytesPtr(ip)
	id := uint64(C.hiddify_wg_allowedips_lookup(table.core.handle, p, l))
	runtime.KeepAlive(table.core)
	if id == 0 {
		return nil
	}
	return table.idToPeer[id]
}

func (table *AllowedIPs) isEmpty() bool {
	table.mutex.RLock()
	defer table.mutex.RUnlock()
	if table.core == nil {
		return true
	}
	empty := C.hiddify_wg_allowedips_is_empty(table.core.handle) != 0
	runtime.KeepAlive(table.core)
	return empty
}

// --- Noise KDF & X25519 helpers (replaces noise-helpers.go) ---

func HMAC1(sum *[blake2s.Size]byte, key, in0 []byte) {
	kp, kl := rsBytesPtr(key)
	p0, l0 := rsBytesPtr(in0)
	C.hiddify_wg_hmac1(kp, kl, p0, l0, (*C.uint8_t)(unsafe.Pointer(&sum[0])))
}

func HMAC2(sum *[blake2s.Size]byte, key, in0, in1 []byte) {
	kp, kl := rsBytesPtr(key)
	p0, l0 := rsBytesPtr(in0)
	p1, l1 := rsBytesPtr(in1)
	C.hiddify_wg_hmac2(kp, kl, p0, l0, p1, l1, (*C.uint8_t)(unsafe.Pointer(&sum[0])))
}

func KDF1(t0 *[blake2s.Size]byte, key, input []byte) {
	kp, kl := rsBytesPtr(key)
	ip, il := rsBytesPtr(input)
	C.hiddify_wg_kdf1(kp, kl, ip, il, (*C.uint8_t)(unsafe.Pointer(&t0[0])))
}

func KDF2(t0, t1 *[blake2s.Size]byte, key, input []byte) {
	kp, kl := rsBytesPtr(key)
	ip, il := rsBytesPtr(input)
	C.hiddify_wg_kdf2(kp, kl, ip, il,
		(*C.uint8_t)(unsafe.Pointer(&t0[0])),
		(*C.uint8_t)(unsafe.Pointer(&t1[0])))
}

func KDF3(t0, t1, t2 *[blake2s.Size]byte, key, input []byte) {
	kp, kl := rsBytesPtr(key)
	ip, il := rsBytesPtr(input)
	C.hiddify_wg_kdf3(kp, kl, ip, il,
		(*C.uint8_t)(unsafe.Pointer(&t0[0])),
		(*C.uint8_t)(unsafe.Pointer(&t1[0])),
		(*C.uint8_t)(unsafe.Pointer(&t2[0])))
}

func isZero(val []byte) bool {
	acc := 1
	for _, b := range val {
		acc &= subtle.ConstantTimeByteEq(b, 0)
	}
	return acc == 1
}

func setZero(arr []byte) {
	for i := range arr {
		arr[i] = 0
	}
}

func (sk *NoisePrivateKey) clamp() {
	sk[0] &= 248
	sk[31] = (sk[31] & 127) | 64
}

func newPrivateKey() (sk NoisePrivateKey, err error) {
	_, err = rand.Read(sk[:])
	sk.clamp()
	return
}

func (sk *NoisePrivateKey) publicKey() (pk NoisePublicKey) {
	C.hiddify_wg_x25519_pubkey(
		(*C.uint8_t)(unsafe.Pointer(&sk[0])),
		(*C.uint8_t)(unsafe.Pointer(&pk[0])),
	)
	return
}

var errInvalidPublicKey = errors.New("invalid public key")

func (sk *NoisePrivateKey) sharedSecret(pk NoisePublicKey) (ss [NoisePublicKeySize]byte, err error) {
	if C.hiddify_wg_x25519_shared_secret(
		(*C.uint8_t)(unsafe.Pointer(&sk[0])),
		(*C.uint8_t)(unsafe.Pointer(&pk[0])),
		(*C.uint8_t)(unsafe.Pointer(&ss[0])),
	) != 0 {
		return ss, errInvalidPublicKey
	}
	return ss, nil
}
