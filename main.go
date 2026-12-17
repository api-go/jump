package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/api-go/crypto"
)

var confAES *crypto.Symmetric

var _ = func() bool {
	crypto.OnSetDefaultAES(func(aes *crypto.Symmetric) { confAES = aes })
	return true
}()

func main() {
	seal := flag.String("seal-key", "", "encrypt an OpenSSH private key in place with confAES")
	configPath := flag.String("config", "config.local.yaml", "configuration file")
	flag.Parse()
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if *seal != "" {
		if err := sealKey(*seal); err != nil {
			logger.Error("key migration failed", "error", err)
			os.Exit(1)
		}
		return
	}
	if err := run(*configPath, logger); err != nil {
		logger.Error("jump stopped", "error", err)
		os.Exit(1)
	}
}

func run(path string, logger *slog.Logger) error {
	config, err := loadConfig(path)
	if err != nil {
		return err
	}
	if config.AuditPath != "" {
		auditFile, err := os.OpenFile(config.AuditPath, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0600)
		if err != nil {
			return fmt.Errorf("audit log: %w", err)
		}
		defer auditFile.Close()
		logger = slog.New(slog.NewJSONHandler(io.MultiWriter(os.Stdout, auditFile), nil))
	}
	server := newServer(config, logger)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := server.startAdmin(ctx); err != nil {
		return err
	}
	if err := server.serve(ctx); err != nil {
		return fmt.Errorf("SSH listener: %w", err)
	}
	return nil
}
