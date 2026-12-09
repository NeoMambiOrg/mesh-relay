// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package protocol

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestEncodeDecodeRoundTrip(t *testing.T) {
	raw := Encode(TypeSend, []byte{1, 2, 3})
	if !bytes.Equal(raw, []byte{0x04, 0, 0, 0, 3, 1, 2, 3}) {
		t.Fatalf("encoded %x", raw)
	}
	f, err := Decode(raw)
	if err != nil || f.Type != TypeSend || !bytes.Equal(f.Body, []byte{1, 2, 3}) {
		t.Fatalf("decode: %v %+v", err, f)
	}
}

func TestDecodeRejectsBadFrames(t *testing.T) {
	cases := map[string][]byte{
		"short":     {0x04, 0, 0},
		"mismatch":  {0x04, 0, 0, 0, 5, 1},
		"too large": {0x04, 0, 0x10, 0, 1},
	}
	for name, raw := range cases {
		if _, err := Decode(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The client signs DOMAIN ‖ nonce ‖ ts(8 BE) ‖ fingerprint with a NUL-terminated domain.
func TestSignMessageLayout(t *testing.T) {
	nonce := bytes.Repeat([]byte{0xAA}, 32)
	fp := bytes.Repeat([]byte{0xBB}, 16)
	msg := SignMessage(nonce, 0x0102030405060708, fp)
	want := "6e656f6d616d62692d72656c61792d763100" + // "neomambi-relay-v1\0"
		hex.EncodeToString(nonce) + "0102030405060708" + hex.EncodeToString(fp)
	if hex.EncodeToString(msg) != want {
		t.Fatalf("sign message\n got %x\nwant %s", msg, want)
	}
}

func TestFingerprintIsSHA256Prefix(t *testing.T) {
	pub := make([]byte, 32)
	// SHA-256 of 32 zero bytes.
	want := "66687aadf862bd776c8fc18b8e9f8e20"
	if got := hex.EncodeToString(Fingerprint(pub)); got != want {
		t.Fatalf("fingerprint %s, want %s", got, want)
	}
}

func TestBodies(t *testing.T) {
	if got := Registered(0, 70000); !bytes.Equal(got, []byte{0, 0xFF, 0xFF}) {
		t.Fatalf("registered saturation %x", got)
	}
	d := Deliver(bytes.Repeat([]byte{1}, 16), bytes.Repeat([]byte{2}, 16), 42, []byte("x"))
	p, err := ParseDeliver(d)
	if err != nil || p.RecvTsMs != 42 || string(p.Payload) != "x" {
		t.Fatalf("deliver %+v %v", p, err)
	}
	code, msg, err := ParseError(ErrorBody(ErrRateLimited, "rate_limited"))
	if err != nil || code != 6 || msg != "rate_limited" {
		t.Fatalf("error body %d %q %v", code, msg, err)
	}
	if _, err := ParseRegister(make([]byte, 119)); err == nil {
		t.Fatal("short REGISTER accepted")
	}
}
