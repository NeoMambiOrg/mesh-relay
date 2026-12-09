// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

// Command mesh-relay-probe checks a running relay end to end: two throwaway
// identities register, exchange one message through the mailbox and one live,
// and acknowledge both. It exits non-zero on any failure.
//
//	mesh-relay-probe wss://relay.example.org/v1/relay
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"
	"time"

	"github.com/NeoMambiOrg/mesh-relay/internal/client"
	"github.com/NeoMambiOrg/mesh-relay/internal/protocol"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: mesh-relay-probe wss://host/v1/relay")
		os.Exit(2)
	}
	if err := probe(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, "FAIL:", err)
		os.Exit(1)
	}
	fmt.Println("OK: register, mailbox delivery, live delivery and ack")
}

func probe(url string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, aKey, _ := ed25519.GenerateKey(rand.Reader)
	_, bKey, _ := ed25519.GenerateKey(rand.Reader)
	bFp := protocol.Fingerprint(bKey.Public().(ed25519.PublicKey))

	a, err := client.Dial(ctx, url, aKey, client.Options{})
	if err != nil {
		return fmt.Errorf("register A: %w", err)
	}
	defer a.Close()

	offline := random(16)
	if err := a.Send(ctx, bFp, offline, []byte("probe: mailbox")); err != nil {
		return err
	}
	time.Sleep(500 * time.Millisecond)

	b, err := client.Dial(ctx, url, bKey, client.Options{})
	if err != nil {
		return fmt.Errorf("register B: %w", err)
	}
	defer b.Close()
	if b.Pending < 1 {
		return fmt.Errorf("B expected a pending message, got %d", b.Pending)
	}
	d, err := b.NextDeliver(ctx)
	if err != nil {
		return fmt.Errorf("mailbox delivery: %w", err)
	}
	if !bytes.Equal(d.MsgID, offline) || !bytes.Equal(d.Src, a.Fingerprint) {
		return fmt.Errorf("mailbox delivery: unexpected message")
	}
	if err := b.Ack(ctx, d.MsgID); err != nil {
		return err
	}

	live := random(16)
	payload := random(2048)
	if err := a.Send(ctx, bFp, live, payload); err != nil {
		return err
	}
	d, err = b.NextDeliver(ctx)
	if err != nil {
		return fmt.Errorf("live delivery: %w", err)
	}
	if !bytes.Equal(d.MsgID, live) || !bytes.Equal(d.Payload, payload) {
		return fmt.Errorf("live delivery: payload mismatch")
	}
	return b.Ack(ctx, d.MsgID)
}

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}
