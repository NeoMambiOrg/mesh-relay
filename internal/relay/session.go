// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package relay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/NeoMambiOrg/mesh-relay/internal/mailbox"
	"github.com/NeoMambiOrg/mesh-relay/internal/protocol"
)

// flushBatch is how many queued messages are read per pass when a session
// registers or asks for a redelivery.
const flushBatch = 200

type session struct {
	srv   *Server
	conn  *websocket.Conn
	ipKey string

	fp    []byte // set after REGISTER
	fpKey string

	out       chan []byte
	needFlush atomic.Bool
	lastRecv  atomic.Int64 // unix ms of the last frame received
	pingSent  atomic.Int64 // unix ms of an unanswered PING, 0 if none

	closeOnce sync.Once
	done      chan struct{}
	cancel    context.CancelFunc
}

func newSession(srv *Server, conn *websocket.Conn, ipKey string) *session {
	return &session{
		srv:   srv,
		conn:  conn,
		ipKey: ipKey,
		out:   make(chan []byte, 256),
		done:  make(chan struct{}),
	}
}

func (ss *session) close(code websocket.StatusCode, reason string) {
	ss.closeOnce.Do(func() {
		close(ss.done)
		// Send the close frame before cancelling: cancelling the read context
		// first would drop the TCP connection without a status code.
		_ = ss.conn.Close(code, reason)
		if ss.cancel != nil {
			ss.cancel()
		}
	})
}

// run drives one connection: HELLO → REGISTER → REGISTERED → frame loop.
func (ss *session) run(parent context.Context) {
	ctx, cancel := context.WithCancel(parent)
	ss.cancel = cancel
	defer cancel()
	defer ss.close(websocket.StatusNormalClosure, "")

	reg, ok := ss.handshake(ctx)
	if !ok {
		return
	}
	ss.fp = bytes.Clone(reg.Fingerprint)
	ss.fpKey = string(ss.fp)
	ss.srv.stats.sessionsTotal.Add(1)
	ss.srv.attach(ss)
	defer ss.srv.detach(ss)

	pending, err := ss.srv.store.Count(ss.fp)
	if err != nil {
		ss.fail(ctx, protocol.ErrInternal, "internal")
		return
	}
	ss.lastRecv.Store(ss.srv.now().UnixMilli())

	go ss.writer(ctx)
	ss.enqueue(protocol.Encode(protocol.TypeRegistered, protocol.Registered(0, pending)))
	if pending > 0 {
		ss.flush()
	}
	go ss.keepalive(ctx)

	ss.readLoop(ctx)
}

// handshake sends HELLO and validates REGISTER.
func (ss *session) handshake(ctx context.Context) (protocol.Register, bool) {
	nonce := make([]byte, protocol.NonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return protocol.Register{}, false
	}
	hello := protocol.Encode(protocol.TypeHello, protocol.Hello(nonce, ss.srv.now().UnixMilli()))
	if err := ss.write(ctx, hello); err != nil {
		return protocol.Register{}, false
	}

	rctx, cancel := context.WithTimeout(ctx, ss.srv.cfg.HelloTimeout)
	typ, raw, err := ss.conn.Read(rctx)
	cancel()
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) && !ss.srv.helloFails.Allow(ss.ipKey) {
			ss.srv.bans.ban(ss.ipKey, ss.srv.cfg.BanDuration)
		}
		return protocol.Register{}, false
	}
	if typ != websocket.MessageBinary {
		ss.fail(ctx, protocol.ErrMalformedFrame, "malformed_frame")
		return protocol.Register{}, false
	}
	f, err := protocol.Decode(raw)
	if err != nil {
		ss.fail(ctx, protocol.ErrMalformedFrame, "malformed_frame")
		return protocol.Register{}, false
	}
	if f.Type != protocol.TypeRegister {
		ss.fail(ctx, protocol.ErrUnauthenticated, "unauthenticated")
		return protocol.Register{}, false
	}
	reg, err := protocol.ParseRegister(f.Body)
	if err != nil {
		ss.fail(ctx, protocol.ErrMalformedFrame, "malformed_frame")
		return protocol.Register{}, false
	}
	if !bytes.Equal(reg.Fingerprint, protocol.Fingerprint(reg.SigningPub)) {
		ss.authFail(ctx, protocol.ErrFingerprintMismatch, "fingerprint_mismatch")
		return protocol.Register{}, false
	}
	skew := ss.srv.now().UnixMilli() - reg.ClientTsMs
	if skew < 0 {
		skew = -skew
	}
	if time.Duration(skew)*time.Millisecond >= ss.srv.cfg.ClockSkew {
		ss.authFail(ctx, protocol.ErrTimestampSkew, "timestamp_skew")
		return protocol.Register{}, false
	}
	msg := protocol.SignMessage(nonce, reg.ClientTsMs, reg.Fingerprint)
	if !ed25519.Verify(ed25519.PublicKey(reg.SigningPub), msg, reg.Signature) {
		ss.authFail(ctx, protocol.ErrSignatureInvalid, "signature_invalid")
		return protocol.Register{}, false
	}
	return reg, true
}

func (ss *session) authFail(ctx context.Context, code uint16, msg string) {
	ss.srv.stats.authFailures.Add(1)
	ss.fail(ctx, code, msg)
}

// fail sends ERROR and closes with 1008 (policy violation).
func (ss *session) fail(ctx context.Context, code uint16, msg string) {
	_ = ss.write(ctx, protocol.Encode(protocol.TypeError, protocol.ErrorBody(code, msg)))
	ss.close(websocket.StatusPolicyViolation, msg)
}

func (ss *session) write(ctx context.Context, frame []byte) error {
	wctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return ss.conn.Write(wctx, websocket.MessageBinary, frame)
}

// enqueue hands a frame to the writer. When the queue is full the session is
// marked for a mailbox redelivery instead of blocking: everything that matters
// is in the mailbox until acknowledged.
func (ss *session) enqueue(frame []byte) bool {
	select {
	case ss.out <- frame:
		return true
	case <-ss.done:
		return false
	default:
		ss.needFlush.Store(true)
		return false
	}
}

func (ss *session) writer(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case f := <-ss.out:
			if err := ss.write(ctx, f); err != nil {
				ss.close(websocket.StatusInternalError, "write failed")
				return
			}
		}
	}
}

// keepalive pings idle sessions, closes dead ones and runs redeliveries.
func (ss *session) keepalive(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		now := ss.srv.now().UnixMilli()
		if sent := ss.pingSent.Load(); sent != 0 {
			if time.Duration(now-sent)*time.Millisecond >= ss.srv.cfg.PongTimeout {
				ss.close(websocket.StatusPolicyViolation, "pong timeout")
				return
			}
		} else if time.Duration(now-ss.lastRecv.Load())*time.Millisecond >= ss.srv.cfg.IdleBeforePing {
			ss.pingSent.Store(now)
			ss.enqueue(protocol.Encode(protocol.TypePing, nil))
		}
		if ss.needFlush.Swap(false) {
			ss.flush()
		}
	}
}

// flush delivers the oldest queued messages. Anything not acknowledged stays
// queued and is delivered again on the next registration.
func (ss *session) flush() {
	msgs, err := ss.srv.store.Pending(ss.fp, flushBatch)
	if err != nil {
		ss.srv.log.Error("mailbox read failed", "err", err)
		return
	}
	for _, m := range msgs {
		if !ss.enqueue(protocol.Encode(protocol.TypeDeliver, protocol.Deliver(m.Src, m.MsgID, m.RecvTsMs, m.Payload))) {
			return
		}
	}
}

func (ss *session) readLoop(ctx context.Context) {
	acked := 0
	for {
		typ, raw, err := ss.conn.Read(ctx)
		if err != nil {
			return
		}
		ss.lastRecv.Store(ss.srv.now().UnixMilli())
		if typ != websocket.MessageBinary {
			continue
		}
		f, err := protocol.Decode(raw)
		if err != nil {
			code, msg := protocol.ErrMalformedFrame, "malformed_frame"
			if errors.Is(err, protocol.ErrBodyTooLarge) {
				code, msg = protocol.ErrPayloadTooLarge, "payload_too_large"
			}
			ss.enqueue(protocol.Encode(protocol.TypeError, protocol.ErrorBody(code, msg)))
			continue
		}
		switch f.Type {
		case protocol.TypeSend:
			ss.handleSend(f.Body)
		case protocol.TypeAck:
			if len(f.Body) != protocol.MsgIDLen {
				ss.enqueue(protocol.Encode(protocol.TypeError, protocol.ErrorBody(protocol.ErrMalformedFrame, "malformed_frame")))
				continue
			}
			if !ss.srv.ackLimiter.Allow(ss.fpKey) {
				ss.rateLimited()
				continue
			}
			if ok, err := ss.srv.store.Ack(ss.fp, f.Body); err == nil && ok {
				ss.srv.stats.acks.Add(1)
				acked++
				// Once a delivered batch is acknowledged, send the next one.
				if acked%flushBatch == 0 {
					ss.needFlush.Store(true)
				}
			}
		case protocol.TypePong:
			ss.pingSent.Store(0)
		case protocol.TypePing:
			// Clients must not send PING; answer anyway, it costs nothing.
			ss.enqueue(protocol.Encode(protocol.TypePong, nil))
		default:
			ss.enqueue(protocol.Encode(protocol.TypeError, protocol.ErrorBody(protocol.ErrMalformedFrame, "malformed_frame")))
		}
	}
}

func (ss *session) rateLimited() {
	ss.srv.stats.rateLimited.Add(1)
	ss.enqueue(protocol.Encode(protocol.TypeError, protocol.ErrorBody(protocol.ErrRateLimited, "rate_limited")))
}

func (ss *session) handleSend(body []byte) {
	send, err := protocol.ParseSend(body)
	if err != nil {
		ss.enqueue(protocol.Encode(protocol.TypeError, protocol.ErrorBody(protocol.ErrMalformedFrame, "malformed_frame")))
		return
	}
	if !ss.srv.sendLimiter.Allow(ss.fpKey) || !ss.srv.bytesLimiter.AllowN(ss.fpKey, float64(len(send.Payload))) {
		ss.rateLimited()
		return
	}
	now := ss.srv.now().UnixMilli()
	m := mailbox.Message{
		Src:      ss.fp,
		MsgID:    bytes.Clone(send.MsgID),
		RecvTsMs: now,
		Payload:  bytes.Clone(send.Payload),
	}
	dst := bytes.Clone(send.Dst)
	stored, dropped, err := ss.srv.store.Put(dst, m)
	if err != nil {
		ss.srv.log.Error("mailbox write failed", "err", err)
		ss.enqueue(protocol.Encode(protocol.TypeError, protocol.ErrorBody(protocol.ErrInternal, "internal")))
		return
	}
	if dropped > 0 {
		ss.srv.stats.dropped.Add(int64(dropped))
	}
	if !stored {
		ss.srv.stats.sendsDuplicate.Add(1)
		return
	}
	if peer := ss.srv.online(dst); peer != nil {
		ss.srv.stats.sendsLive.Add(1)
		peer.enqueue(protocol.Encode(protocol.TypeDeliver, protocol.Deliver(m.Src, m.MsgID, m.RecvTsMs, m.Payload)))
		return
	}
	ss.srv.stats.sendsMailbox.Add(1)
}
