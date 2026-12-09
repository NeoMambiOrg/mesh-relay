// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

// Package mailbox is the durable store-and-forward queue of the relay.
//
// Messages are kept per recipient fingerprint, ordered by the time the server
// received them, until the recipient acknowledges them or they expire. Each
// mailbox is capped by message count and by bytes; when a cap is reached the
// oldest messages are dropped first. Storage is a single bbolt file.
//
// Layout (all keys raw bytes):
//
//	box/<dst(16)>/<recv_ts_ms(8) ‖ msg_id(16)>  → src(16) ‖ payload
//	idx/<dst(16) ‖ msg_id(16)>                 → recv_ts_ms(8)
//	stat/<dst(16)>                             → count(8) ‖ bytes(8)
package mailbox

import (
	"bytes"
	"encoding/binary"
	"errors"
	"time"

	bolt "go.etcd.io/bbolt"
)

var (
	bucketBox  = []byte("box")
	bucketIdx  = []byte("idx")
	bucketStat = []byte("stat")
)

// Message is one queued message.
type Message struct {
	Src      []byte
	MsgID    []byte
	RecvTsMs int64
	Payload  []byte
}

// Limits bounds each mailbox.
type Limits struct {
	MaxMessages int
	MaxBytes    int64
	TTL         time.Duration
}

// Store is the bbolt-backed mailbox.
type Store struct {
	db     *bolt.DB
	limits Limits
}

// Open opens (or creates) the store at path.
func Open(path string, limits Limits) (*Store, error) {
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 5 * time.Second})
	if err != nil {
		return nil, err
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range [][]byte{bucketBox, bucketIdx, bucketStat} {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db, limits: limits}, nil
}

// Close closes the underlying file.
func (s *Store) Close() error { return s.db.Close() }

// Put stores a message for dst. A message whose msg_id is already queued for
// the same recipient is ignored (the same packet may arrive over two paths).
// It reports whether the message was new and how many old ones were dropped
// to respect the caps.
func (s *Store) Put(dst []byte, m Message) (stored bool, dropped int, err error) {
	if int64(len(m.Payload)) > s.limits.MaxBytes {
		return false, 0, errors.New("message larger than the mailbox")
	}
	err = s.db.Update(func(tx *bolt.Tx) error {
		idx := tx.Bucket(bucketIdx)
		ik := idxKey(dst, m.MsgID)
		if idx.Get(ik) != nil {
			return nil
		}
		box, err := tx.Bucket(bucketBox).CreateBucketIfNotExists(dst)
		if err != nil {
			return err
		}
		count, size := readStat(tx, dst)
		val := append(append([]byte{}, m.Src...), m.Payload...)
		if err := box.Put(boxKey(m.RecvTsMs, m.MsgID), val); err != nil {
			return err
		}
		if err := idx.Put(ik, u64(uint64(m.RecvTsMs))); err != nil {
			return err
		}
		count++
		size += int64(len(m.Payload))
		stored = true

		// Drop the oldest until both caps hold.
		c := box.Cursor()
		for k, v := c.First(); k != nil && (count > int64(s.limits.MaxMessages) || size > s.limits.MaxBytes); k, v = c.First() {
			size -= int64(len(v) - 16)
			count--
			dropped++
			if err := idx.Delete(idxKey(dst, k[8:])); err != nil {
				return err
			}
			if err := c.Delete(); err != nil {
				return err
			}
		}
		return writeStat(tx, dst, count, size)
	})
	return stored, dropped, err
}

// Pending returns up to limit unacknowledged messages for dst, oldest first.
// limit <= 0 means all.
func (s *Store) Pending(dst []byte, limit int) ([]Message, error) {
	var out []Message
	err := s.db.View(func(tx *bolt.Tx) error {
		box := tx.Bucket(bucketBox).Bucket(dst)
		if box == nil {
			return nil
		}
		c := box.Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			out = append(out, Message{
				Src:      bytes.Clone(v[:16]),
				MsgID:    bytes.Clone(k[8:]),
				RecvTsMs: int64(binary.BigEndian.Uint64(k[:8])),
				Payload:  bytes.Clone(v[16:]),
			})
			if limit > 0 && len(out) >= limit {
				break
			}
		}
		return nil
	})
	return out, err
}

// Count returns how many messages are queued for dst.
func (s *Store) Count(dst []byte) (int, error) {
	var n int64
	err := s.db.View(func(tx *bolt.Tx) error {
		n, _ = readStat(tx, dst)
		return nil
	})
	return int(n), err
}

// Ack removes msgID from dst's mailbox. Unknown ids are ignored.
func (s *Store) Ack(dst, msgID []byte) (bool, error) {
	removed := false
	err := s.db.Update(func(tx *bolt.Tx) error {
		idx := tx.Bucket(bucketIdx)
		ik := idxKey(dst, msgID)
		ts := idx.Get(ik)
		if ts == nil {
			return nil
		}
		box := tx.Bucket(bucketBox).Bucket(dst)
		if box == nil {
			return idx.Delete(ik)
		}
		k := boxKey(int64(binary.BigEndian.Uint64(ts)), msgID)
		v := box.Get(k)
		if v == nil {
			return idx.Delete(ik)
		}
		count, size := readStat(tx, dst)
		count--
		size -= int64(len(v) - 16)
		if err := box.Delete(k); err != nil {
			return err
		}
		if err := idx.Delete(ik); err != nil {
			return err
		}
		removed = true
		return writeStat(tx, dst, count, size)
	})
	return removed, err
}

// Expire deletes every message older than the TTL. It returns how many it
// removed.
func (s *Store) Expire(now time.Time) (int, error) {
	cutoff := now.Add(-s.limits.TTL).UnixMilli()
	removed := 0
	err := s.db.Update(func(tx *bolt.Tx) error {
		boxes := tx.Bucket(bucketBox)
		idx := tx.Bucket(bucketIdx)
		var empty [][]byte
		err := boxes.ForEachBucket(func(dst []byte) error {
			box := boxes.Bucket(dst)
			count, size := readStat(tx, dst)
			c := box.Cursor()
			for k, v := c.First(); k != nil && int64(binary.BigEndian.Uint64(k[:8])) < cutoff; k, v = c.First() {
				count--
				size -= int64(len(v) - 16)
				removed++
				if err := idx.Delete(idxKey(dst, k[8:])); err != nil {
					return err
				}
				if err := c.Delete(); err != nil {
					return err
				}
			}
			if count <= 0 {
				empty = append(empty, bytes.Clone(dst))
				return nil
			}
			return writeStat(tx, dst, count, size)
		})
		if err != nil {
			return err
		}
		for _, dst := range empty {
			if err := boxes.DeleteBucket(dst); err != nil && !errors.Is(err, bolt.ErrBucketNotFound) {
				return err
			}
			if err := tx.Bucket(bucketStat).Delete(dst); err != nil {
				return err
			}
		}
		return nil
	})
	return removed, err
}

// Totals reports the number of mailboxes, messages and payload bytes stored.
func (s *Store) Totals() (boxes, messages int, size int64, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketStat).ForEach(func(_, v []byte) error {
			boxes++
			messages += int(binary.BigEndian.Uint64(v[:8]))
			size += int64(binary.BigEndian.Uint64(v[8:]))
			return nil
		})
	})
	return
}

func boxKey(ts int64, msgID []byte) []byte {
	k := make([]byte, 8, 8+len(msgID))
	binary.BigEndian.PutUint64(k, uint64(ts))
	return append(k, msgID...)
}

func idxKey(dst, msgID []byte) []byte {
	return append(append(make([]byte, 0, len(dst)+len(msgID)), dst...), msgID...)
}

func u64(v uint64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, v)
	return b
}

func readStat(tx *bolt.Tx, dst []byte) (count, size int64) {
	v := tx.Bucket(bucketStat).Get(dst)
	if v == nil {
		return 0, 0
	}
	return int64(binary.BigEndian.Uint64(v[:8])), int64(binary.BigEndian.Uint64(v[8:]))
}

func writeStat(tx *bolt.Tx, dst []byte, count, size int64) error {
	st := tx.Bucket(bucketStat)
	if count <= 0 {
		return st.Delete(dst)
	}
	v := make([]byte, 16)
	binary.BigEndian.PutUint64(v[:8], uint64(count))
	binary.BigEndian.PutUint64(v[8:], uint64(size))
	return st.Put(dst, v)
}
