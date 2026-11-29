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
	"encoding/binary"
	"errors"
	"unsafe"
)

// QUIC version 1 Initial packets (RFC 9000, RFC 9001) for the <qi> tag, built in Rust
// (libhiddify_rs, crate hiddify-wg), the same builder as hiddify-sing-box's WireGuard noise.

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

// quicInitialPackets returns count client Initial packets of one connection to sni: the first
// carries the ClientHello, the others PING frames, as retransmissions would.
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
