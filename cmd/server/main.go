// Command server runs the F5 WAF policy editor.
//
// Configuration (environment):
//
//	ADDR  listen address (default ":8080"); PORT is honoured when ADDR is unset
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/labstack/echo/v5"

	"github.com/f5devcentral/f5-waf-policy-editor/internal/policy"
	"github.com/f5devcentral/f5-waf-policy-editor/internal/web"
)

func main() {
	if err := policy.SchemaError(); err != nil {
		slog.Error("policy schema failed to load", "err", err)
		os.Exit(1)
	}

	addr := os.Getenv("ADDR")
	if addr == "" {
		addr = ":8080"
		if port := os.Getenv("PORT"); port != "" {
			addr = ":" + port
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	sc := echo.StartConfig{Address: addr, HideBanner: true}
	slog.Info("starting WAF policy editor", "addr", addr)
	if err := sc.Start(ctx, web.New()); err != nil && !errors.Is(err, http.ErrServerClosed) {
		slog.Error("server stopped", "err", err)
		os.Exit(1)
	}
}
