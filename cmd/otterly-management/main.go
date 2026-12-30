package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/lixiannn/otterly-deceptive/internal/management"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		if err := checkHealth(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "otterly-management:", err)
			os.Exit(1)
		}
		return
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "otterly-management:", err)
		os.Exit(1)
	}
}

func run() error {
	listen := environment("OTTERLY_MANAGEMENT_LISTEN", "127.0.0.1:8081")
	dataDir := environment("OTTERLY_MANAGEMENT_DATA_DIR", "./management-data")
	telemetryDir := os.Getenv("OTTERLY_TELEMETRY_DIR")
	allowedHosts := splitList(environment("OTTERLY_MANAGEMENT_ALLOWED_HOSTS", "localhost,127.0.0.1,::1"))
	service, err := management.NewService(dataDir, telemetryDir, os.Getenv)
	if err != nil {
		return err
	}
	defer service.Close()
	handler := management.NewHTTPHandler(service, management.HTTPOptions{AllowedHosts: allowedHosts})
	server := &http.Server{
		Addr: listen, Handler: handler, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 5 * time.Minute, IdleTimeout: 60 * time.Second,
		MaxHeaderBytes: 1 << 20,
	}
	errorsChannel := make(chan error, 1)
	go func() { errorsChannel <- server.ListenAndServe() }()
	fmt.Fprintf(os.Stderr, "otterly-management listening on %s\n", listen)
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	select {
	case <-signals:
	case err := <-errorsChannel:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return server.Shutdown(ctx)
}

func checkHealth(args []string) error {
	flags := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	address := flags.String("url", environment("OTTERLY_MANAGEMENT_HEALTH_URL", "http://127.0.0.1:8081/healthz"), "health endpoint")
	if err := flags.Parse(args); err != nil {
		return err
	}
	client := &http.Client{Timeout: 3 * time.Second}
	response, err := client.Get(*address)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64*1024))
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("health endpoint returned HTTP %d", response.StatusCode)
	}
	return nil
}

func environment(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}

func splitList(value string) []string {
	parts := strings.Split(value, ",")
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}
