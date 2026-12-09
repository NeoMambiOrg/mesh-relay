// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package mailbox

import (
	"bytes"
	"path/filepath"
	"testing"
	"time"
)

func open(t *testing.T, l Limits) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "m.db"), l)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func id(b byte) []byte { return bytes.Repeat([]byte{b}, 16) }

func TestPutPendingAckDedup(t *testing.T) {
	s := open(t, Limits{MaxMessages: 10, MaxBytes: 1 << 20, TTL: time.Hour})
	dst := id(9)
	for i := byte(1); i <= 3; i++ {
		ok, _, err := s.Put(dst, Message{Src: id(1), MsgID: id(i), RecvTsMs: int64(i), Payload: []byte{i}})
		if err != nil || !ok {
			t.Fatalf("put %d: %v %v", i, ok, err)
		}
	}
	if ok, _, _ := s.Put(dst, Message{Src: id(1), MsgID: id(2), RecvTsMs: 99, Payload: []byte{2}}); ok {
		t.Fatal("duplicate msg_id stored twice")
	}
	msgs, _ := s.Pending(dst, 0)
	if len(msgs) != 3 || msgs[0].MsgID[0] != 1 || msgs[2].MsgID[0] != 3 {
		t.Fatalf("pending order %+v", msgs)
	}
	if ok, _ := s.Ack(dst, id(2)); !ok {
		t.Fatal("ack failed")
	}
	if n, _ := s.Count(dst); n != 2 {
		t.Fatalf("count %d", n)
	}
	if ok, _ := s.Ack(dst, id(2)); ok {
		t.Fatal("second ack removed something")
	}
}

func TestCapsDropOldest(t *testing.T) {
	s := open(t, Limits{MaxMessages: 2, MaxBytes: 1 << 20, TTL: time.Hour})
	dst := id(9)
	var dropped int
	for i := byte(1); i <= 4; i++ {
		_, d, _ := s.Put(dst, Message{Src: id(1), MsgID: id(i), RecvTsMs: int64(i), Payload: []byte{i}})
		dropped += d
	}
	msgs, _ := s.Pending(dst, 0)
	if dropped != 2 || len(msgs) != 2 || msgs[0].MsgID[0] != 3 {
		t.Fatalf("dropped %d msgs %+v", dropped, msgs)
	}

	b := open(t, Limits{MaxMessages: 100, MaxBytes: 10, TTL: time.Hour})
	b.Put(dst, Message{Src: id(1), MsgID: id(1), RecvTsMs: 1, Payload: make([]byte, 6)})
	b.Put(dst, Message{Src: id(1), MsgID: id(2), RecvTsMs: 2, Payload: make([]byte, 6)})
	if n, _ := b.Count(dst); n != 1 {
		t.Fatalf("byte cap: %d messages", n)
	}
	if _, _, err := b.Put(dst, Message{Src: id(1), MsgID: id(3), RecvTsMs: 3, Payload: make([]byte, 11)}); err == nil {
		t.Fatal("oversized message accepted")
	}
}

func TestExpireAndReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "m.db")
	l := Limits{MaxMessages: 10, MaxBytes: 1 << 20, TTL: time.Hour}
	s, _ := Open(path, l)
	now := time.Now()
	dst := id(9)
	s.Put(dst, Message{Src: id(1), MsgID: id(1), RecvTsMs: now.Add(-2 * time.Hour).UnixMilli(), Payload: []byte("old")})
	s.Put(dst, Message{Src: id(1), MsgID: id(2), RecvTsMs: now.UnixMilli(), Payload: []byte("new")})
	s.Close()

	s, err := Open(path, l)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if n, _ := s.Count(dst); n != 2 {
		t.Fatalf("after reopen %d", n)
	}
	if n, _ := s.Expire(now); n != 1 {
		t.Fatalf("expired %d", n)
	}
	msgs, _ := s.Pending(dst, 0)
	if len(msgs) != 1 || string(msgs[0].Payload) != "new" {
		t.Fatalf("left %+v", msgs)
	}
	boxes, m, size, _ := s.Totals()
	if boxes != 1 || m != 1 || size != 3 {
		t.Fatalf("totals %d %d %d", boxes, m, size)
	}
}
