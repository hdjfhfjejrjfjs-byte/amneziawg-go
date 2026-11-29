package device

/*
#include "hiddify_rs.h"
*/
import "C"

import (
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/poly1305"

	"github.com/amnezia-vpn/amneziawg-go/v3/tai64n"
)

type handshakeState int

const (
	handshakeZeroed = handshakeState(iota)
	handshakeInitiationCreated
	handshakeInitiationConsumed
	handshakeResponseCreated
	handshakeResponseConsumed
)

func (hs handshakeState) String() string {
	switch hs {
	case handshakeZeroed:
		return "handshakeZeroed"
	case handshakeInitiationCreated:
		return "handshakeInitiationCreated"
	case handshakeInitiationConsumed:
		return "handshakeInitiationConsumed"
	case handshakeResponseCreated:
		return "handshakeResponseCreated"
	case handshakeResponseConsumed:
		return "handshakeResponseConsumed"
	default:
		return fmt.Sprintf("Handshake(UNKNOWN:%d)", int(hs))
	}
}

const (
	NoiseConstruction = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
	WGIdentifier      = "WireGuard v1 zx2c4 Jason@zx2c4.com"
	WGLabelMAC1       = "mac1----"
	WGLabelCookie     = "cookie--"
)

const (
	MessageUnknownType     uint32 = 0
	MessageInitiationType  uint32 = 1
	MessageResponseType    uint32 = 2
	MessageCookieReplyType uint32 = 3
	MessageTransportType   uint32 = 4
)

const (
	MessageInitiationSize      = 148
	MessageResponseSize        = 92
	MessageCookieReplySize     = 64
	MessageTransportHeaderSize = 16
	MessageTransportSize       = MessageTransportHeaderSize + poly1305.TagSize
	MessageKeepaliveSize       = MessageTransportSize
	MessageHandshakeSize       = MessageInitiationSize
)

const (
	MessageTransportOffsetReceiver = 4
	MessageTransportOffsetCounter  = 8
	MessageTransportOffsetContent  = 16
)

type MessageInitiation struct {
	Type      uint32
	Sender    uint32
	Ephemeral NoisePublicKey
	Static    [NoisePublicKeySize + poly1305.TagSize]byte
	Timestamp [tai64n.TimestampSize + poly1305.TagSize]byte
	MAC1      [blake2s.Size128]byte
	MAC2      [blake2s.Size128]byte
}

type MessageResponse struct {
	Type      uint32
	Sender    uint32
	Receiver  uint32
	Ephemeral NoisePublicKey
	Empty     [poly1305.TagSize]byte
	MAC1      [blake2s.Size128]byte
	MAC2      [blake2s.Size128]byte
}

type MessageTransport struct {
	Type     uint32
	Receiver uint32
	Counter  uint64
	Content  []byte
}

type MessageCookieReply struct {
	Type     uint32
	Receiver uint32
	Nonce    [chacha20poly1305.NonceSizeX]byte
	Cookie   [blake2s.Size128 + poly1305.TagSize]byte
}

type Handshake struct {
	state                     handshakeState
	mutex                     sync.RWMutex
	hash                      [blake2s.Size]byte
	chainKey                  [blake2s.Size]byte
	presharedKey              NoisePresharedKey
	localEphemeral            NoisePrivateKey
	localIndex                uint32
	remoteIndex               uint32
	remoteStatic              NoisePublicKey
	remoteEphemeral           NoisePublicKey
	precomputedStaticStatic   [NoisePublicKeySize]byte
	lastTimestamp             tai64n.Timestamp
	lastInitiationConsumption time.Time
	lastSentHandshake         time.Time
}

var (
	InitialChainKey [blake2s.Size]byte
	InitialHash     [blake2s.Size]byte
	ZeroNonce       [chacha20poly1305.NonceSize]byte
)

func init() {
	C.hiddify_wg_noise_initial_keys(
		(*C.uint8_t)(unsafe.Pointer(&InitialChainKey[0])),
		(*C.uint8_t)(unsafe.Pointer(&InitialHash[0])),
	)
}

func mixKey(dst, c *[blake2s.Size]byte, data []byte) {
	KDF1(dst, c[:], data)
}

func mixHash(dst, h *[blake2s.Size]byte, data []byte) {
	dp, dl := rsBytesPtr(data)
	C.hiddify_wg_noise_mix_hash(
		(*C.uint8_t)(unsafe.Pointer(&h[0])),
		dp, dl,
		(*C.uint8_t)(unsafe.Pointer(&dst[0])),
	)
}

func (h *Handshake) Clear() {
	setZero(h.localEphemeral[:])
	setZero(h.remoteEphemeral[:])
	setZero(h.chainKey[:])
	setZero(h.hash[:])
	h.localIndex = 0
	h.state = handshakeZeroed
}

func (h *Handshake) mixHash(data []byte) {
	mixHash(&h.hash, &h.hash, data)
}

func (h *Handshake) mixKey(data []byte) {
	mixKey(&h.chainKey, &h.chainKey, data)
}

type rsAeadCore struct {
	h C.uintptr_t
}

func freeAeadCore(h C.uintptr_t) {
	if h != 0 {
		C.hiddify_wg_aead_free(h)
	}
}

type rsWgAEAD struct {
	core *rsAeadCore
}

func newRsWgAEAD(key *[32]byte) cipher.AEAD {
	h := C.hiddify_wg_aead_new((*C.uint8_t)(unsafe.Pointer(&key[0])))
	c := &rsAeadCore{h: h}
	runtime.AddCleanup(c, freeAeadCore, h)
	return &rsWgAEAD{core: c}
}

func (a *rsWgAEAD) NonceSize() int { return chacha20poly1305.NonceSize }
func (a *rsWgAEAD) Overhead() int  { return chacha20poly1305.Overhead }

func sliceForAppend(in []byte, n int) (head, tail []byte) {
	if total := len(in) + n; cap(in) >= total {
		head = in[:total]
	} else {
		head = make([]byte, total)
		copy(head, in)
	}
	tail = head[len(in):]
	return
}

func (a *rsWgAEAD) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != chacha20poly1305.NonceSize {
		panic("chacha20poly1305: bad nonce length passed to Seal")
	}
	ret, out := sliceForAppend(dst, len(plaintext)+chacha20poly1305.Overhead)
	copy(out, plaintext)
	ap, al := rsBytesPtr(additionalData)
	n := C.hiddify_wg_aead_seal(
		a.core.h,
		(*C.uint8_t)(unsafe.Pointer(&nonce[0])),
		ap, al,
		(*C.uint8_t)(unsafe.Pointer(&out[0])),
		C.size_t(len(out)),
		C.size_t(len(plaintext)),
	)
	runtime.KeepAlive(a.core)
	if n < 0 {
		panic("chacha20poly1305: seal failed")
	}
	return ret[:len(dst)+int(n)]
}

var errAeadOpenFailed = errors.New("chacha20poly1305: message authentication failed")

func (a *rsWgAEAD) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != chacha20poly1305.NonceSize {
		panic("chacha20poly1305: bad nonce length passed to Open")
	}
	if len(ciphertext) < chacha20poly1305.Overhead {
		return nil, errAeadOpenFailed
	}
	ret, out := sliceForAppend(dst, len(ciphertext))
	copy(out, ciphertext)
	ap, al := rsBytesPtr(additionalData)
	n := C.hiddify_wg_aead_open(
		a.core.h,
		(*C.uint8_t)(unsafe.Pointer(&nonce[0])),
		ap, al,
		(*C.uint8_t)(unsafe.Pointer(&out[0])),
		C.size_t(len(ciphertext)),
	)
	runtime.KeepAlive(a.core)
	if n < 0 {
		return nil, errAeadOpenFailed
	}
	return ret[:len(dst)+int(n)], nil
}

func (device *Device) CreateMessageInitiation(peer *Peer) (*MessageInitiation, error) {
	device.staticIdentity.RLock()
	defer device.staticIdentity.RUnlock()

	handshake := &peer.handshake
	handshake.mutex.Lock()
	defer handshake.mutex.Unlock()

	now := time.Now()
	var msg MessageInitiation
	msg.Type = device.headers.init.Load().PickOne()
	var outErr C.HiddifyBuf

	rc := C.hiddify_wg_noise_create_initiation(
		(*C.uint8_t)(unsafe.Pointer(&device.staticIdentity.publicKey[0])),
		(*C.uint8_t)(unsafe.Pointer(&handshake.remoteStatic[0])),
		(*C.uint8_t)(unsafe.Pointer(&handshake.precomputedStaticStatic[0])),
		C.int64_t(now.Unix()),
		C.uint32_t(now.Nanosecond()),
		(*C.uint8_t)(unsafe.Pointer(&handshake.localEphemeral[0])),
		(*C.uint8_t)(unsafe.Pointer(&msg.Ephemeral[0])),
		(*C.uint8_t)(unsafe.Pointer(&msg.Static[0])),
		(*C.uint8_t)(unsafe.Pointer(&msg.Timestamp[0])),
		(*C.uint8_t)(unsafe.Pointer(&handshake.chainKey[0])),
		(*C.uint8_t)(unsafe.Pointer(&handshake.hash[0])),
		&outErr,
	)
	if rc != 0 {
		err := rsTakeError(outErr, "create initiation failed")
		if err.Error() == "invalid public key" {
			return nil, errInvalidPublicKey
		}
		return nil, err
	}

	var err error
	device.indexTable.Delete(handshake.localIndex)
	msg.Sender, err = device.indexTable.NewIndexForHandshake(peer, handshake)
	if err != nil {
		return nil, err
	}
	handshake.localIndex = msg.Sender
	handshake.state = handshakeInitiationCreated
	return &msg, nil
}

func (device *Device) ConsumeMessageInitiation(msg *MessageInitiation) *Peer {
	if msg.Type != MessageInitiationType {
		return nil
	}

	device.staticIdentity.RLock()
	defer device.staticIdentity.RUnlock()

	var (
		peerPK   NoisePublicKey
		chainKey [blake2s.Size]byte
		hash     [blake2s.Size]byte
	)
	if C.hiddify_wg_noise_consume_init_stage1(
		(*C.uint8_t)(unsafe.Pointer(&device.staticIdentity.privateKey[0])),
		(*C.uint8_t)(unsafe.Pointer(&device.staticIdentity.publicKey[0])),
		(*C.uint8_t)(unsafe.Pointer(&msg.Ephemeral[0])),
		(*C.uint8_t)(unsafe.Pointer(&msg.Static[0])),
		(*C.uint8_t)(unsafe.Pointer(&peerPK[0])),
		(*C.uint8_t)(unsafe.Pointer(&chainKey[0])),
		(*C.uint8_t)(unsafe.Pointer(&hash[0])),
	) != 0 {
		return nil
	}

	peer := device.LookupPeer(peerPK)
	if peer == nil || !peer.isRunning.Load() {
		return nil
	}

	handshake := &peer.handshake
	var timestamp tai64n.Timestamp
	var newCK, newHash [blake2s.Size]byte

	handshake.mutex.RLock()
	rc := C.hiddify_wg_noise_consume_init_stage2(
		(*C.uint8_t)(unsafe.Pointer(&chainKey[0])),
		(*C.uint8_t)(unsafe.Pointer(&hash[0])),
		(*C.uint8_t)(unsafe.Pointer(&handshake.precomputedStaticStatic[0])),
		(*C.uint8_t)(unsafe.Pointer(&msg.Timestamp[0])),
		(*C.uint8_t)(unsafe.Pointer(&timestamp[0])),
		(*C.uint8_t)(unsafe.Pointer(&newCK[0])),
		(*C.uint8_t)(unsafe.Pointer(&newHash[0])),
	)
	if rc != 0 {
		handshake.mutex.RUnlock()
		return nil
	}
	replay := !timestamp.After(handshake.lastTimestamp)
	flood := time.Since(handshake.lastInitiationConsumption) <= HandshakeInitationRate
	handshake.mutex.RUnlock()

	if replay {
		device.log.Verbosef("%v - ConsumeMessageInitiation: handshake replay @ %v", peer, timestamp)
		return nil
	}
	if flood {
		device.log.Verbosef("%v - ConsumeMessageInitiation: handshake flood", peer)
		return nil
	}

	handshake.mutex.Lock()
	handshake.hash = newHash
	handshake.chainKey = newCK
	handshake.remoteIndex = msg.Sender
	handshake.remoteEphemeral = msg.Ephemeral
	if timestamp.After(handshake.lastTimestamp) {
		handshake.lastTimestamp = timestamp
	}
	now := time.Now()
	if now.After(handshake.lastInitiationConsumption) {
		handshake.lastInitiationConsumption = now
	}
	handshake.state = handshakeInitiationConsumed
	handshake.mutex.Unlock()

	setZero(hash[:])
	setZero(chainKey[:])
	setZero(newHash[:])
	setZero(newCK[:])
	return peer
}

func (device *Device) CreateMessageResponse(peer *Peer) (*MessageResponse, error) {
	handshake := &peer.handshake
	handshake.mutex.Lock()
	defer handshake.mutex.Unlock()

	if handshake.state != handshakeInitiationConsumed {
		return nil, errors.New("handshake initiation must be consumed first")
	}

	var err error
	device.indexTable.Delete(handshake.localIndex)
	handshake.localIndex, err = device.indexTable.NewIndexForHandshake(peer, handshake)
	if err != nil {
		return nil, err
	}

	var msg MessageResponse
	msg.Type = device.headers.response.Load().PickOne()
	msg.Sender = handshake.localIndex
	msg.Receiver = handshake.remoteIndex

	var newCK, newHash [blake2s.Size]byte
	var outErr C.HiddifyBuf
	rc := C.hiddify_wg_noise_create_response(
		(*C.uint8_t)(unsafe.Pointer(&handshake.chainKey[0])),
		(*C.uint8_t)(unsafe.Pointer(&handshake.hash[0])),
		(*C.uint8_t)(unsafe.Pointer(&handshake.remoteEphemeral[0])),
		(*C.uint8_t)(unsafe.Pointer(&handshake.remoteStatic[0])),
		(*C.uint8_t)(unsafe.Pointer(&handshake.presharedKey[0])),
		(*C.uint8_t)(unsafe.Pointer(&handshake.localEphemeral[0])),
		(*C.uint8_t)(unsafe.Pointer(&msg.Ephemeral[0])),
		(*C.uint8_t)(unsafe.Pointer(&msg.Empty[0])),
		(*C.uint8_t)(unsafe.Pointer(&newCK[0])),
		(*C.uint8_t)(unsafe.Pointer(&newHash[0])),
		&outErr,
	)
	if rc != 0 {
		return nil, rsTakeError(outErr, "create response failed")
	}
	handshake.chainKey = newCK
	handshake.hash = newHash
	handshake.state = handshakeResponseCreated
	return &msg, nil
}

func (device *Device) ConsumeMessageResponse(msg *MessageResponse) *Peer {
	if msg.Type != MessageResponseType {
		return nil
	}

	lookup := device.indexTable.Lookup(msg.Receiver)
	handshake := lookup.handshake
	if handshake == nil {
		return nil
	}

	var newCK, newHash [blake2s.Size]byte
	ok := func() bool {
		handshake.mutex.RLock()
		defer handshake.mutex.RUnlock()
		if handshake.state != handshakeInitiationCreated {
			return false
		}
		device.staticIdentity.RLock()
		defer device.staticIdentity.RUnlock()
		return C.hiddify_wg_noise_consume_response(
			(*C.uint8_t)(unsafe.Pointer(&handshake.chainKey[0])),
			(*C.uint8_t)(unsafe.Pointer(&handshake.hash[0])),
			(*C.uint8_t)(unsafe.Pointer(&handshake.localEphemeral[0])),
			(*C.uint8_t)(unsafe.Pointer(&device.staticIdentity.privateKey[0])),
			(*C.uint8_t)(unsafe.Pointer(&handshake.presharedKey[0])),
			(*C.uint8_t)(unsafe.Pointer(&msg.Ephemeral[0])),
			(*C.uint8_t)(unsafe.Pointer(&msg.Empty[0])),
			(*C.uint8_t)(unsafe.Pointer(&newCK[0])),
			(*C.uint8_t)(unsafe.Pointer(&newHash[0])),
		) == 0
	}()
	if !ok {
		return nil
	}

	handshake.mutex.Lock()
	handshake.hash = newHash
	handshake.chainKey = newCK
	handshake.remoteIndex = msg.Sender
	handshake.state = handshakeResponseConsumed
	handshake.mutex.Unlock()

	setZero(newHash[:])
	setZero(newCK[:])
	return lookup.peer
}

func (peer *Peer) BeginSymmetricSession() error {
	device := peer.device
	handshake := &peer.handshake
	handshake.mutex.Lock()
	defer handshake.mutex.Unlock()

	var isInitiator bool
	var initFlag C.uint8_t
	switch handshake.state {
	case handshakeResponseConsumed:
		isInitiator = true
		initFlag = 1
	case handshakeResponseCreated:
		isInitiator = false
		initFlag = 0
	default:
		return fmt.Errorf("invalid state for keypair derivation: %v", handshake.state)
	}

	var sendKey, recvKey [chacha20poly1305.KeySize]byte
	C.hiddify_wg_noise_derive_keys(
		(*C.uint8_t)(unsafe.Pointer(&handshake.chainKey[0])),
		initFlag,
		(*C.uint8_t)(unsafe.Pointer(&sendKey[0])),
		(*C.uint8_t)(unsafe.Pointer(&recvKey[0])),
	)

	setZero(handshake.chainKey[:])
	setZero(handshake.hash[:])
	setZero(handshake.localEphemeral[:])
	peer.handshake.state = handshakeZeroed

	keypair := new(Keypair)
	keypair.send = newRsWgAEAD(&sendKey)
	keypair.receive = newRsWgAEAD(&recvKey)

	setZero(sendKey[:])
	setZero(recvKey[:])

	keypair.created = time.Now()
	keypair.replayFilter.Reset()
	keypair.isInitiator = isInitiator
	keypair.localIndex = peer.handshake.localIndex
	keypair.remoteIndex = peer.handshake.remoteIndex

	device.indexTable.SwapIndexForKeypair(handshake.localIndex, keypair)
	handshake.localIndex = 0

	keypairs := &peer.keypairs
	keypairs.Lock()
	defer keypairs.Unlock()

	previous := keypairs.previous
	next := keypairs.next.Load()
	current := keypairs.current

	if isInitiator {
		if next != nil {
			keypairs.next.Store(nil)
			keypairs.previous = next
			device.DeleteKeypair(current)
		} else {
			keypairs.previous = current
		}
		device.DeleteKeypair(previous)
		keypairs.current = keypair
	} else {
		keypairs.next.Store(keypair)
		device.DeleteKeypair(next)
		keypairs.previous = nil
		device.DeleteKeypair(previous)
	}
	return nil
}

func (peer *Peer) ReceivedWithKeypair(receivedKeypair *Keypair) bool {
	keypairs := &peer.keypairs
	if keypairs.next.Load() != receivedKeypair {
		return false
	}
	keypairs.Lock()
	defer keypairs.Unlock()
	if keypairs.next.Load() != receivedKeypair {
		return false
	}
	old := keypairs.previous
	keypairs.previous = keypairs.current
	peer.device.DeleteKeypair(old)
	keypairs.current = keypairs.next.Load()
	keypairs.next.Store(nil)
	return true
}

func (device *Device) JunkPackets() [][]byte {
	var bufs [][]byte
	min := device.junk.min.Load()
	max := device.junk.max.Load()
	for range device.junk.count.Load() {
		buf := make([]byte, min+fastrandn(max-min))
		rand.Read(buf)
		bufs = append(bufs, buf)
	}
	return bufs
}

func (device *Device) HeaderProtectionCipher(salt []byte) (*chacha20.Cipher, error) {
	device.headerProtection.RLock()
	defer device.headerProtection.RUnlock()
	if device.headerProtection.key.IsZero() {
		return nil, nil
	}
	return chacha20.NewUnauthenticatedCipher(device.headerProtection.key[:], salt)
}
