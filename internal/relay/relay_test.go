// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package relay_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/NeoMambiOrg/mesh-relay/internal/client"
	"github.com/NeoMambiOrg/mesh-relay/internal/mailbox"
	"github.com/NeoMambiOrg/mesh-relay/internal/protocol"
	"github.com/NeoMambiOrg/mesh-relay/internal/relay"
)

type env struct {
	url   string
	srv   *httptest.Server
	store *mailbox.Store
}

func start(t *testing.T, cfg relay.Config) *env {
	t.Helper()
	store, err := mailbox.Open(filepath.Join(t.TempDir(), "m.db"), mailbox.Limits{MaxMessages: 1000, MaxBytes: 50 << 20, TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	r := relay.New(cfg, store, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ts := httptest.NewServer(r.Handler())
	t.Cleanup(func() { r.Shutdown(); ts.Close(); store.Close() })
	return &env{url: "ws" + strings.TrimPrefix(ts.URL, "http") + "/v1/relay", srv: ts, store: store}
}

func key(t *testing.T) ed25519.PrivateKey {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return c
}

func msgID(b byte) []byte { return bytes.Repeat([]byte{b}, 16) }

func TestLiveDeliveryAndAck(t *testing.T) {
	e := start(t, relay.DefaultConfig())
	c := ctx(t)
	a, err := client.Dial(c, e.url, key(t), client.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := client.Dial(c, e.url, key(t), client.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	payload := []byte("opaque noise ciphertext")
	if err := a.Send(c, b.Fingerprint, msgID(1), payload); err != nil {
		t.Fatal(err)
	}
	d, err := b.NextDeliver(c)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(d.Src, a.Fingerprint) || !bytes.Equal(d.MsgID, msgID(1)) || !bytes.Equal(d.Payload, payload) {
		t.Fatalf("deliver %+v", d)
	}
	if err := b.Ack(c, d.MsgID); err != nil {
		t.Fatal(err)
	}
	waitCount(t, e.store, b.Fingerprint, 0)
}

func TestOfflineMailboxSurvivesReconnect(t *testing.T) {
	e := start(t, relay.DefaultConfig())
	c := ctx(t)
	bKey := key(t)
	bFp := protocol.Fingerprint(bKey.Public().(ed25519.PublicKey))

	a, err := client.Dial(c, e.url, key(t), client.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	for i := byte(1); i <= 3; i++ {
		if err := a.Send(c, bFp, msgID(i), []byte{i}); err != nil {
			t.Fatal(err)
		}
	}
	// Same packet over a second path: stored once.
	_ = a.Send(c, bFp, msgID(2), []byte{2})
	waitCount(t, e.store, bFp, 3)

	b, err := client.Dial(c, e.url, bKey, client.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if b.Pending != 3 {
		t.Fatalf("pending_count %d", b.Pending)
	}
	for i := byte(1); i <= 3; i++ {
		d, err := b.NextDeliver(c)
		if err != nil {
			t.Fatal(err)
		}
		if d.MsgID[0] != i {
			t.Fatalf("order: got %d want %d", d.MsgID[0], i)
		}
		if i != 3 {
			_ = b.Ack(c, d.MsgID)
		}
	}
	b.Close()
	waitCount(t, e.store, bFp, 1)

	// The unacknowledged message comes back on the next session.
	b, err = client.Dial(c, e.url, bKey, client.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	d, err := b.NextDeliver(c)
	if err != nil || d.MsgID[0] != 3 {
		t.Fatalf("redelivery %+v %v", d, err)
	}
}

func TestRegisterFailures(t *testing.T) {
	e := start(t, relay.DefaultConfig())
	c := ctx(t)
	cases := []struct {
		name string
		opt  client.Options
		code uint16
	}{
		{"bad signature", client.Options{BadSignature: true}, protocol.ErrSignatureInvalid},
		{"clock skew", client.Options{ClockOffset: 2 * time.Minute}, protocol.ErrTimestampSkew},
		{"fingerprint", client.Options{WrongFingerprint: true}, protocol.ErrFingerprintMismatch},
	}
	for _, tc := range cases {
		_, err := client.Dial(c, e.url, key(t), tc.opt)
		var re *client.RegisterError
		if !errors.As(err, &re) || re.Code != tc.code {
			t.Errorf("%s: got %v, want code %d", tc.name, err, tc.code)
		}
	}
}

func TestSendBeforeRegisterIsRejected(t *testing.T) {
	e := start(t, relay.DefaultConfig())
	c := ctx(t)
	conn, _, err := websocket.Dial(c, e.url, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	if _, _, err := conn.Read(c); err != nil { // HELLO
		t.Fatal(err)
	}
	_ = conn.Write(c, websocket.MessageBinary, protocol.Encode(protocol.TypeSend, protocol.EncodeSend(msgID(1), msgID(2), nil)))
	_, raw, err := conn.Read(c)
	if err != nil {
		t.Fatal(err)
	}
	f, _ := protocol.Decode(raw)
	code, _, _ := protocol.ParseError(f.Body)
	if f.Type != protocol.TypeError || code != protocol.ErrUnauthenticated {
		t.Fatalf("got 0x%02x code %d", f.Type, code)
	}
	if _, _, err := conn.Read(c); websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
		t.Fatalf("close status %v", err)
	}
}

func TestNewSessionReplacesOld(t *testing.T) {
	e := start(t, relay.DefaultConfig())
	c := ctx(t)
	k := key(t)
	old, err := client.Dial(c, e.url, k, client.Options{})
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := client.Dial(c, e.url, k, client.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	if _, err := old.Read(c); websocket.CloseStatus(err) != 4001 {
		t.Fatalf("old session close: %v", err)
	}
}

func TestPingPongAndTimeout(t *testing.T) {
	cfg := relay.DefaultConfig()
	cfg.IdleBeforePing = time.Second
	cfg.PongTimeout = 2 * time.Second
	e := start(t, cfg)
	c := ctx(t)
	a, err := client.Dial(c, e.url, key(t), client.Options{})
	if err != nil {
		t.Fatal(err)
	}
	f, err := a.Read(c)
	if err != nil || f.Type != protocol.TypePing {
		t.Fatalf("expected PING, got %+v %v", f, err)
	}
	// No PONG: the server closes the session.
	for {
		if _, err := a.Read(c); err != nil {
			if websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
				t.Fatalf("close: %v", err)
			}
			return
		}
	}
}

func TestRateLimitAnswersWithoutClosing(t *testing.T) {
	cfg := relay.DefaultConfig()
	cfg.SendsPerMinute = 2
	e := start(t, cfg)
	c := ctx(t)
	a, err := client.Dial(c, e.url, key(t), client.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	for i := byte(1); i <= 3; i++ {
		_ = a.Send(c, msgID(9), msgID(i), []byte{i})
	}
	f, err := a.Read(c)
	if err != nil {
		t.Fatal(err)
	}
	code, _, _ := protocol.ParseError(f.Body)
	if f.Type != protocol.TypeError || code != protocol.ErrRateLimited {
		t.Fatalf("got 0x%02x %d", f.Type, code)
	}
	// Still connected.
	if err := a.Ack(c, msgID(1)); err != nil {
		t.Fatal(err)
	}
}

func TestHealthAndMetricsGate(t *testing.T) {
	e := start(t, relay.DefaultConfig())
	res, err := http.Get(e.srv.URL + "/v1/health")
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("health %v %v", res, err)
	}
	res, _ = http.Get(e.srv.URL + "/v1/metrics")
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("metrics without token: %d", res.StatusCode)
	}
}

func waitCount(t *testing.T, s *mailbox.Store, fp []byte, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		n, _ := s.Count(fp)
		if n == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("mailbox count %d, want %d", n, want)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
