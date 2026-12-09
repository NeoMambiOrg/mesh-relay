// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

// Command mesh-relay runs the Freedom Mesh internet relay.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/NeoMambiOrg/mesh-relay/internal/mailbox"
	"github.com/NeoMambiOrg/mesh-relay/internal/relay"
)

var version = "dev"

func main() {
	addr := flag.String("addr", env("RELAY_ADDR", ":8080"), "listen address")
	dataDir := flag.String("data", env("RELAY_DATA_DIR", "./data"), "directory for the mailbox database")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		println(version)
		return
	}

	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level()}))

	if err := os.MkdirAll(*dataDir, 0o700); err != nil {
		log.Error("cannot create data dir", "err", err)
		os.Exit(1)
	}
	store, err := mailbox.Open(filepath.Join(*dataDir, "mailbox.db"), mailbox.Limits{
		MaxMessages: envInt("RELAY_MAILBOX_MAX_MESSAGES", 1000),
		MaxBytes:    int64(envInt("RELAY_MAILBOX_MAX_MIB", 50)) << 20,
		TTL:         time.Duration(envInt("RELAY_MAILBOX_TTL_DAYS", 7)) * 24 * time.Hour,
	})
	if err != nil {
		log.Error("cannot open mailbox", "err", err)
		os.Exit(1)
	}
	defer store.Close()

	cfg := relay.DefaultConfig()
	cfg.TrustProxyHeaders = env("RELAY_TRUST_PROXY", "false") == "true"
	cfg.MetricsToken = os.Getenv("RELAY_METRICS_TOKEN")
	cfg.ConnsPerIPPerMin = float64(envInt("RELAY_CONNS_PER_IP_PER_MIN", int(cfg.ConnsPerIPPerMin)))
	cfg.SendsPerMinute = float64(envInt("RELAY_SENDS_PER_MIN", int(cfg.SendsPerMinute)))

	srv := relay.New(cfg, store, log)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go srv.RunJanitor(ctx, 10*time.Minute)

	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	go func() {
		<-ctx.Done()
		srv.Shutdown()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(sctx)
	}()
	log.Info("mesh-relay listening", "addr", *addr, "version", version)
	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("server failed", "err", err)
		os.Exit(1)
	}
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func envInt(k string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(k)); err == nil && v > 0 {
		return v
	}
	return def
}

func level() slog.Level {
	if os.Getenv("RELAY_LOG_LEVEL") == "debug" {
		return slog.LevelDebug
	}
	return slog.LevelInfo
}
