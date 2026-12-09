// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

// Package relay is the Freedom Mesh internet relay: an authenticated WebSocket
// pass-through with a durable store-and-forward mailbox. It never sees
// plaintext: payloads are end-to-end encrypted mesh packets.
package relay

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/NeoMambiOrg/mesh-relay/internal/mailbox"
)

// Config holds the tunables of a server.
type Config struct {
	// ClockSkew is the accepted |client_ts - server_ts| in REGISTER.
	ClockSkew time.Duration
	// HelloTimeout is how long a client has to answer HELLO with REGISTER.
	HelloTimeout time.Duration
	// IdleBeforePing is the silence after which the server sends PING.
	IdleBeforePing time.Duration
	// PongTimeout closes the session when no PONG follows a PING.
	PongTimeout time.Duration

	SendsPerMinute    float64 // per fingerprint
	SendBytesPerMin   float64 // per fingerprint
	AcksPerMinute     float64 // per fingerprint
	ConnsPerIPPerMin  float64 // per client IP, before authentication
	HelloFailsPerIP   float64 // unanswered HELLOs per IP per minute before a ban
	BanDuration       time.Duration
	TrustProxyHeaders bool // use X-Forwarded-For / X-Real-IP (behind Traefik)

	// MetricsToken protects /v1/metrics; empty disables the endpoint.
	MetricsToken string
}

// DefaultConfig follows docs/PROTOCOL.md and the operational limits in README.
func DefaultConfig() Config {
	return Config{
		ClockSkew:        60 * time.Second,
		HelloTimeout:     15 * time.Second,
		IdleBeforePing:   45 * time.Second,
		PongTimeout:      30 * time.Second,
		SendsPerMinute:   120,
		SendBytesPerMin:  5 << 20,
		AcksPerMinute:    600,
		ConnsPerIPPerMin: 60,
		HelloFailsPerIP:  10,
		BanDuration:      5 * time.Minute,
	}
}

// Server accepts relay sessions.
type Server struct {
	cfg   Config
	store *mailbox.Store
	log   *slog.Logger
	now   func() time.Time

	mu       sync.Mutex
	sessions map[string]*session // fingerprint (raw string) → session

	connLimiter  *Limiter
	helloFails   *Limiter
	bans         *banList
	sendLimiter  *Limiter
	bytesLimiter *Limiter
	ackLimiter   *Limiter
	ipKeySalt    []byte

	stats struct {
		sessionsTotal  atomic.Int64
		authFailures   atomic.Int64
		sendsLive      atomic.Int64
		sendsMailbox   atomic.Int64
		sendsDuplicate atomic.Int64
		acks           atomic.Int64
		rateLimited    atomic.Int64
		dropped        atomic.Int64
		expired        atomic.Int64
	}
	started time.Time
}

// New builds a server on top of a mailbox store.
func New(cfg Config, store *mailbox.Store, log *slog.Logger) *Server {
	salt := make([]byte, 32)
	_, _ = rand.Read(salt)
	return &Server{
		cfg:          cfg,
		store:        store,
		log:          log,
		now:          time.Now,
		sessions:     make(map[string]*session),
		connLimiter:  NewLimiter(cfg.ConnsPerIPPerMin, 200_000),
		helloFails:   NewLimiter(cfg.HelloFailsPerIP, 200_000),
		bans:         newBanList(),
		sendLimiter:  NewLimiter(cfg.SendsPerMinute, 500_000),
		bytesLimiter: NewLimiter(cfg.SendBytesPerMin, 500_000),
		ackLimiter:   NewLimiter(cfg.AcksPerMinute, 500_000),
		ipKeySalt:    salt,
		started:      time.Now(),
	}
}

// Handler returns the HTTP handler: the WebSocket at /v1/relay plus health
// and metrics.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/relay", s.serveRelay)
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("GET /v1/ready", s.serveReady)
	mux.HandleFunc("GET /v1/metrics", s.serveMetrics)
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("Freedom Mesh relay. Protocol: https://github.com/NeoMambiOrg/mesh-relay\n"))
	})
	return mux
}

// RunJanitor expires old mailbox messages until ctx ends.
func (s *Server) RunJanitor(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		n, err := s.store.Expire(s.now())
		if err != nil {
			s.log.Error("mailbox expiry failed", "err", err)
		} else if n > 0 {
			s.stats.expired.Add(int64(n))
			s.log.Info("mailbox expiry", "removed", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Shutdown closes every session.
func (s *Server) Shutdown() {
	s.mu.Lock()
	all := make([]*session, 0, len(s.sessions))
	for _, ss := range s.sessions {
		all = append(all, ss)
	}
	s.mu.Unlock()
	for _, ss := range all {
		ss.close(websocket.StatusGoingAway, "server shutting down")
	}
}

func (s *Server) serveRelay(w http.ResponseWriter, r *http.Request) {
	ipKey := s.ipKey(r)
	if s.bans.banned(ipKey) || !s.connLimiter.Allow(ipKey) {
		s.stats.rateLimited.Add(1)
		http.Error(w, "too many connections", http.StatusTooManyRequests)
		return
	}
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		// Native clients do not send Origin; browsers are not a target.
		InsecureSkipVerify: true,
	})
	if err != nil {
		return
	}
	conn.SetReadLimit(5 + (1 << 20))
	sess := newSession(s, conn, ipKey)
	sess.run(r.Context())
}

func (s *Server) serveReady(w http.ResponseWriter, _ *http.Request) {
	if _, err := s.store.Count(make([]byte, 16)); err != nil {
		http.Error(w, "store unavailable", http.StatusServiceUnavailable)
		return
	}
	_, _ = w.Write([]byte("ok"))
}

func (s *Server) serveMetrics(w http.ResponseWriter, r *http.Request) {
	if s.cfg.MetricsToken == "" {
		http.NotFound(w, r)
		return
	}
	got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !hmac.Equal([]byte(got), []byte(s.cfg.MetricsToken)) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	boxes, msgs, size, err := s.store.Totals()
	if err != nil {
		http.Error(w, "store unavailable", http.StatusServiceUnavailable)
		return
	}
	s.mu.Lock()
	online := len(s.sessions)
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"uptime_seconds":       int64(time.Since(s.started).Seconds()),
		"sessions_online":      online,
		"sessions_total":       s.stats.sessionsTotal.Load(),
		"auth_failures_total":  s.stats.authFailures.Load(),
		"send_live_total":      s.stats.sendsLive.Load(),
		"send_mailbox_total":   s.stats.sendsMailbox.Load(),
		"send_duplicate_total": s.stats.sendsDuplicate.Load(),
		"ack_total":            s.stats.acks.Load(),
		"rate_limited_total":   s.stats.rateLimited.Load(),
		"mailbox_dropped":      s.stats.dropped.Load(),
		"mailbox_expired":      s.stats.expired.Load(),
		"mailboxes":            boxes,
		"mailbox_messages":     msgs,
		"mailbox_bytes":        size,
	})
}

// ipKey derives an opaque per-process key from the client IP so limits work
// without keeping addresses in memory dumps or logs.
func (s *Server) ipKey(r *http.Request) string {
	ip := ""
	if s.cfg.TrustProxyHeaders {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			ip = strings.TrimSpace(strings.Split(xff, ",")[0])
		} else if xr := r.Header.Get("X-Real-IP"); xr != "" {
			ip = strings.TrimSpace(xr)
		}
	}
	if ip == "" {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		ip = host
	}
	m := hmac.New(sha256.New, s.ipKeySalt)
	m.Write([]byte(ip))
	return hex.EncodeToString(m.Sum(nil)[:12])
}

// attach makes sess the only session of its fingerprint, closing an older one
// with status 4001 (replaced by a new session).
func (s *Server) attach(sess *session) {
	s.mu.Lock()
	prev := s.sessions[sess.fpKey]
	s.sessions[sess.fpKey] = sess
	s.mu.Unlock()
	if prev != nil && prev != sess {
		prev.close(4001, "replaced by a new session")
	}
}

func (s *Server) detach(sess *session) {
	s.mu.Lock()
	if s.sessions[sess.fpKey] == sess {
		delete(s.sessions, sess.fpKey)
	}
	s.mu.Unlock()
}

func (s *Server) online(fp []byte) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessions[string(fp)]
}
