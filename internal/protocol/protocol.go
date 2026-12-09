// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

// Package protocol implements the Freedom Mesh relay wire format (v1).
//
// Every WebSocket message is binary: type(1) ‖ body_len(4, big-endian) ‖ body.
// The canonical description is docs/PROTOCOL.md; the client reference
// implementation is RelayFrames in the freedom-mesh SDK.
package protocol

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// Version is the protocol version announced in HELLO.
const Version byte = 1

// Frame types.
const (
	TypeHello      byte = 0x01
	TypeRegister   byte = 0x02
	TypeRegistered byte = 0x03
	TypeSend       byte = 0x04
	TypeDeliver    byte = 0x05
	TypeAck        byte = 0x06
	TypePing       byte = 0x07
	TypePong       byte = 0x08
	TypeError      byte = 0xFF
)

// Error codes carried in ERROR frames.
const (
	ErrUnauthenticated     uint16 = 1
	ErrSignatureInvalid    uint16 = 2
	ErrTimestampSkew       uint16 = 3
	ErrFingerprintMismatch uint16 = 4
	ErrPayloadTooLarge     uint16 = 5
	ErrRateLimited         uint16 = 6
	ErrRecipientUnknown    uint16 = 7
	ErrMalformedFrame      uint16 = 8
	ErrVersionUnsupported  uint16 = 9
	ErrInternal            uint16 = 10
)

// MaxBodyLen is the largest body a frame may carry (1 MiB).
const MaxBodyLen = 1 << 20

// HeaderLen is the size of the type + length header.
const HeaderLen = 5

// Sizes of the fixed fields.
const (
	FingerprintLen = 16
	MsgIDLen       = 16
	NonceLen       = 32
	PubKeyLen      = ed25519.PublicKeySize
	SignatureLen   = ed25519.SignatureSize
	registerLen    = PubKeyLen + FingerprintLen + 8 + SignatureLen
)

// DomainSeparator prefixes the bytes signed in REGISTER.
var DomainSeparator = []byte("neomambi-relay-v1\x00")

// Errors returned by the decoders.
var (
	ErrShortFrame    = errors.New("frame shorter than its header")
	ErrBodyTooLarge  = errors.New("frame body larger than 1 MiB")
	ErrLengthMissing = errors.New("frame length does not match its body")
	ErrBadBody       = errors.New("frame body has the wrong size")
)

// Frame is one decoded wire frame.
type Frame struct {
	Type byte
	Body []byte
}

// Encode serialises a frame. It panics if body exceeds MaxBodyLen: callers
// build bodies from validated input.
func Encode(t byte, body []byte) []byte {
	if len(body) > MaxBodyLen {
		panic("protocol: body too large")
	}
	out := make([]byte, HeaderLen+len(body))
	out[0] = t
	binary.BigEndian.PutUint32(out[1:5], uint32(len(body)))
	copy(out[HeaderLen:], body)
	return out
}

// Decode parses one frame. The declared length must match the message size
// exactly, as in the client.
func Decode(raw []byte) (Frame, error) {
	if len(raw) < HeaderLen {
		return Frame{}, ErrShortFrame
	}
	n := binary.BigEndian.Uint32(raw[1:5])
	if n > MaxBodyLen {
		return Frame{}, ErrBodyTooLarge
	}
	if uint32(len(raw)-HeaderLen) != n {
		return Frame{}, ErrLengthMissing
	}
	return Frame{Type: raw[0], Body: raw[HeaderLen:]}, nil
}

// Hello builds a HELLO body: version ‖ nonce ‖ server_ts_ms.
func Hello(nonce []byte, serverTsMs int64) []byte {
	b := make([]byte, 1+NonceLen+8)
	b[0] = Version
	copy(b[1:], nonce)
	binary.BigEndian.PutUint64(b[1+NonceLen:], uint64(serverTsMs))
	return b
}

// Register is a parsed REGISTER body.
type Register struct {
	SigningPub  []byte
	Fingerprint []byte
	ClientTsMs  int64
	Signature   []byte
}

// ParseRegister parses signing_pub ‖ fingerprint ‖ client_ts_ms ‖ signature.
func ParseRegister(body []byte) (Register, error) {
	if len(body) != registerLen {
		return Register{}, ErrBadBody
	}
	return Register{
		SigningPub:  body[0:32],
		Fingerprint: body[32:48],
		ClientTsMs:  int64(binary.BigEndian.Uint64(body[48:56])),
		Signature:   body[56:120],
	}, nil
}

// EncodeRegister builds a REGISTER body (used by tests and clients).
func EncodeRegister(pub, fingerprint []byte, clientTsMs int64, sig []byte) []byte {
	b := make([]byte, 0, registerLen)
	b = append(b, pub...)
	b = append(b, fingerprint...)
	b = binary.BigEndian.AppendUint64(b, uint64(clientTsMs))
	return append(b, sig...)
}

// Fingerprint returns SHA-256(signing_pub)[0..16].
func Fingerprint(pub []byte) []byte {
	sum := sha256.Sum256(pub)
	return sum[:FingerprintLen]
}

// SignMessage builds DomainSeparator ‖ nonce ‖ client_ts_ms ‖ fingerprint.
func SignMessage(nonce []byte, clientTsMs int64, fingerprint []byte) []byte {
	b := make([]byte, 0, len(DomainSeparator)+NonceLen+8+FingerprintLen)
	b = append(b, DomainSeparator...)
	b = append(b, nonce...)
	b = binary.BigEndian.AppendUint64(b, uint64(clientTsMs))
	return append(b, fingerprint...)
}

// Registered builds status ‖ pending_count (saturated at 65535).
func Registered(status byte, pending int) []byte {
	if pending > 0xFFFF {
		pending = 0xFFFF
	}
	if pending < 0 {
		pending = 0
	}
	b := []byte{status, 0, 0}
	binary.BigEndian.PutUint16(b[1:], uint16(pending))
	return b
}

// Send is a parsed SEND body.
type Send struct {
	Dst     []byte
	MsgID   []byte
	Payload []byte
}

// ParseSend parses dst_fingerprint ‖ msg_id ‖ payload.
func ParseSend(body []byte) (Send, error) {
	if len(body) < FingerprintLen+MsgIDLen {
		return Send{}, ErrBadBody
	}
	return Send{Dst: body[:16], MsgID: body[16:32], Payload: body[32:]}, nil
}

// EncodeSend builds a SEND body (used by tests and clients).
func EncodeSend(dst, msgID, payload []byte) []byte {
	b := make([]byte, 0, 32+len(payload))
	b = append(b, dst...)
	b = append(b, msgID...)
	return append(b, payload...)
}

// Deliver builds src_fingerprint ‖ msg_id ‖ server_recv_ts_ms ‖ payload.
func Deliver(src, msgID []byte, recvTsMs int64, payload []byte) []byte {
	b := make([]byte, 0, 40+len(payload))
	b = append(b, src...)
	b = append(b, msgID...)
	b = binary.BigEndian.AppendUint64(b, uint64(recvTsMs))
	return append(b, payload...)
}

// Delivered is a parsed DELIVER body.
type Delivered struct {
	Src, MsgID []byte
	RecvTsMs   int64
	Payload    []byte
}

// ParseDeliver parses a DELIVER body (used by tests and clients).
func ParseDeliver(body []byte) (Delivered, error) {
	if len(body) < 40 {
		return Delivered{}, ErrBadBody
	}
	return Delivered{
		Src:      body[:16],
		MsgID:    body[16:32],
		RecvTsMs: int64(binary.BigEndian.Uint64(body[32:40])),
		Payload:  body[40:],
	}, nil
}

// ErrorBody builds code ‖ utf8 message.
func ErrorBody(code uint16, msg string) []byte {
	b := make([]byte, 2, 2+len(msg))
	binary.BigEndian.PutUint16(b, code)
	return append(b, msg...)
}

// ParseError parses an ERROR body (used by tests and clients).
func ParseError(body []byte) (uint16, string, error) {
	if len(body) < 2 {
		return 0, "", ErrBadBody
	}
	return binary.BigEndian.Uint16(body[:2]), string(body[2:]), nil
}
