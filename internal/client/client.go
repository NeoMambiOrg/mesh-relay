// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

// Package client is a minimal relay client that follows the same steps as the
// freedom-mesh RelayClient. It is used by the tests and by mesh-relay-probe.
package client

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"

	"github.com/coder/websocket"

	"github.com/NeoMambiOrg/mesh-relay/internal/protocol"
)

// Client is one authenticated relay session.
type Client struct {
	Conn        *websocket.Conn
	Priv        ed25519.PrivateKey
	Fingerprint []byte
	Pending     int
}

// Options tweak the handshake, to exercise failures in tests.
type Options struct {
	ClockOffset      time.Duration
	BadSignature     bool
	WrongFingerprint bool
}

// RegisterError is an ERROR answer to REGISTER.
type RegisterError struct {
	Code uint16
	Msg  string
}

func (e *RegisterError) Error() string { return fmt.Sprintf("relay error %d %s", e.Code, e.Msg) }

// Dial opens url (ws:// or wss://…/v1/relay) and registers with priv.
func Dial(ctx context.Context, url string, priv ed25519.PrivateKey, opt Options) (*Client, error) {
	conn, _, err := websocket.Dial(ctx, url, nil)
	if err != nil {
		return nil, err
	}
	conn.SetReadLimit(5 + (1 << 20))
	c := &Client{Conn: conn, Priv: priv}
	if err := c.register(ctx, opt); err != nil {
		conn.CloseNow()
		return nil, err
	}
	return c, nil
}

func (c *Client) register(ctx context.Context, opt Options) error {
	f, err := c.Read(ctx)
	if err != nil {
		return err
	}
	if f.Type != protocol.TypeHello || len(f.Body) != 41 || f.Body[0] != protocol.Version {
		return errors.New("bad HELLO")
	}
	nonce := f.Body[1:33]
	pub := c.Priv.Public().(ed25519.PublicKey)
	fp := protocol.Fingerprint(pub)
	c.Fingerprint = fp
	sent := fp
	if opt.WrongFingerprint {
		sent = make([]byte, 16)
	}
	ts := time.Now().Add(opt.ClockOffset).UnixMilli()
	sig := ed25519.Sign(c.Priv, protocol.SignMessage(nonce, ts, sent))
	if opt.BadSignature {
		sig[0] ^= 0xFF
	}
	if err := c.Write(ctx, protocol.TypeRegister, protocol.EncodeRegister(pub, sent, ts, sig)); err != nil {
		return err
	}
	f, err = c.Read(ctx)
	if err != nil {
		return err
	}
	switch f.Type {
	case protocol.TypeRegistered:
		if len(f.Body) != 3 {
			return errors.New("bad REGISTERED")
		}
		c.Pending = int(f.Body[1])<<8 | int(f.Body[2])
		return nil
	case protocol.TypeError:
		code, msg, _ := protocol.ParseError(f.Body)
		return &RegisterError{Code: code, Msg: msg}
	default:
		return fmt.Errorf("unexpected frame 0x%02x", f.Type)
	}
}

// Write sends one frame.
func (c *Client) Write(ctx context.Context, t byte, body []byte) error {
	return c.Conn.Write(ctx, websocket.MessageBinary, protocol.Encode(t, body))
}

// Read returns the next frame.
func (c *Client) Read(ctx context.Context) (protocol.Frame, error) {
	typ, raw, err := c.Conn.Read(ctx)
	if err != nil {
		return protocol.Frame{}, err
	}
	if typ != websocket.MessageBinary {
		return protocol.Frame{}, errors.New("text frame")
	}
	return protocol.Decode(raw)
}

// Send sends payload to dst.
func (c *Client) Send(ctx context.Context, dst, msgID, payload []byte) error {
	return c.Write(ctx, protocol.TypeSend, protocol.EncodeSend(dst, msgID, payload))
}

// Ack acknowledges msgID.
func (c *Client) Ack(ctx context.Context, msgID []byte) error {
	return c.Write(ctx, protocol.TypeAck, msgID)
}

// NextDeliver waits for a DELIVER, answering PINGs on the way.
func (c *Client) NextDeliver(ctx context.Context) (protocol.Delivered, error) {
	for {
		f, err := c.Read(ctx)
		if err != nil {
			return protocol.Delivered{}, err
		}
		switch f.Type {
		case protocol.TypeDeliver:
			return protocol.ParseDeliver(f.Body)
		case protocol.TypePing:
			if err := c.Write(ctx, protocol.TypePong, nil); err != nil {
				return protocol.Delivered{}, err
			}
		case protocol.TypeError:
			code, msg, _ := protocol.ParseError(f.Body)
			return protocol.Delivered{}, &RegisterError{Code: code, Msg: msg}
		}
	}
}

// Close closes the session normally.
func (c *Client) Close() { c.Conn.Close(websocket.StatusNormalClosure, "") }
