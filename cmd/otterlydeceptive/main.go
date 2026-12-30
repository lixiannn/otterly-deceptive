package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/lixiannn/otterly-deceptive/internal/approval"
	"github.com/lixiannn/otterly-deceptive/internal/canary"
	"github.com/lixiannn/otterly-deceptive/internal/config"
	"github.com/lixiannn/otterly-deceptive/internal/model"
	"github.com/lixiannn/otterly-deceptive/internal/openapi"
	"github.com/lixiannn/otterly-deceptive/internal/planner"
	"github.com/lixiannn/otterly-deceptive/internal/runtime"
	"github.com/lixiannn/otterly-deceptive/internal/telemetry"
	"github.com/lixiannn/otterly-deceptive/internal/validation"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "plan":
		err = runPlan(os.Args[2:])
	case "validate":
		err = runValidate(os.Args[2:])
	case "digest":
		err = runDigest(os.Args[2:])
	case "approve":
		err = runApprove(os.Args[2:])
	case "serve":
		err = runServe(os.Args[2:])
	case "healthcheck":
		err = runHealthcheck(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "otterlydeceptive:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: otterlydeceptive <plan|validate|digest|approve|serve|healthcheck> [flags]")
}

func runHealthcheck(args []string) error {
	flags := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	address := flags.String("url", "", "runtime control health endpoint")
	bundleDir := flags.String("bundle", "", "approved bundle used to determine the control endpoint")
	if err := flags.Parse(args); err != nil {
		return err
	}
	healthURL := *address
	if healthURL == "" && *bundleDir != "" {
		data, err := os.ReadFile(filepath.Join(*bundleDir, "config.json"))
		if err != nil {
			return err
		}
		cfg, err := config.Parse(data)
		if err != nil {
			return err
		}
		host, port, err := net.SplitHostPort(cfg.ControlListen)
		if err != nil {
			return err
		}
		if host == "" || host == "0.0.0.0" || host == "::" {
			host = "127.0.0.1"
		}
		healthURL = "http://" + net.JoinHostPort(host, port) + "/healthz"
	}
	if healthURL == "" {
		healthURL = "http://127.0.0.1:9090/healthz"
	}
	client := &http.Client{Timeout: 3 * time.Second}
	response, err := client.Get(healthURL)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64*1024))
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("runtime health endpoint returned HTTP %d", response.StatusCode)
	}
	return nil
}

func runValidate(args []string) error {
	flags := flag.NewFlagSet("validate", flag.ContinueOnError)
	openapiPath := flags.String("openapi", "", "OpenAPI JSON or YAML file")
	planPath := flags.String("plan", "", "deception plan JSON")
	configPath := flags.String("config", "", "service configuration JSON")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *openapiPath == "" || *planPath == "" || *configPath == "" {
		return fmt.Errorf("validate requires --openapi, --plan, and --config")
	}
	openapiData, err := os.ReadFile(*openapiPath)
	if err != nil {
		return err
	}
	spec, err := openapi.Parse(openapiData)
	if err != nil {
		return err
	}
	planData, err := os.ReadFile(*planPath)
	if err != nil {
		return err
	}
	var plan model.Plan
	if err := jsonUnmarshalStrict(planData, &plan); err != nil {
		return fmt.Errorf("decode plan: %w", err)
	}
	configData, err := os.ReadFile(*configPath)
	if err != nil {
		return err
	}
	cfg, err := config.Parse(configData)
	if err != nil {
		return err
	}
	report := validation.Validate(plan, spec, cfg)
	encoded, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(encoded))
	if !report.Valid {
		return fmt.Errorf("plan validation failed with %d finding(s)", len(report.Findings))
	}
	return nil
}

func runDigest(args []string) error {
	flags := flag.NewFlagSet("digest", flag.ContinueOnError)
	planPath := flags.String("plan", "", "deception plan JSON")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *planPath == "" {
		return fmt.Errorf("digest requires --plan")
	}
	planData, err := os.ReadFile(*planPath)
	if err != nil {
		return err
	}
	var plan model.Plan
	if err := jsonUnmarshalStrict(planData, &plan); err != nil {
		return fmt.Errorf("decode plan: %w", err)
	}
	digest, _, err := approval.PlanDigest(plan)
	if err != nil {
		return err
	}
	fmt.Println(digest)
	return nil
}

func runPlan(args []string) error {
	flags := flag.NewFlagSet("plan", flag.ContinueOnError)
	openapiPath := flags.String("openapi", "", "OpenAPI JSON or YAML file")
	plannerPath := flags.String("planner", "", "BYO planner configuration JSON")
	configPath := flags.String("config", "", "service configuration JSON for policy validation")
	outPath := flags.String("out", "plan.draft.json", "draft plan output")
	reportPath := flags.String("review", "", "human review report output")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *openapiPath == "" || *plannerPath == "" || *configPath == "" {
		return fmt.Errorf("plan requires --openapi, --planner, and --config")
	}
	openapiData, err := os.ReadFile(*openapiPath)
	if err != nil {
		return err
	}
	spec, err := openapi.Parse(openapiData)
	if err != nil {
		return err
	}
	cfgData, err := os.ReadFile(*configPath)
	if err != nil {
		return err
	}
	cfg, err := config.Parse(cfgData)
	if err != nil {
		return err
	}
	plannerData, err := os.ReadFile(*plannerPath)
	if err != nil {
		return err
	}
	plannerFile, err := planner.ParseConfig(plannerData)
	if err != nil {
		return err
	}
	plannerConfig, err := planner.ResolveConfig(plannerFile, os.Getenv)
	if err != nil {
		return err
	}
	client := &planner.Client{Config: plannerConfig}
	result, err := client.GenerateValidatedWithContext(context.Background(), spec, planner.ContextForService(cfg, spec), func(plan model.Plan) validation.Report {
		return validation.Validate(plan, spec, cfg)
	})
	if err != nil {
		return err
	}
	report := validation.Validate(result.Plan, spec, cfg)
	digest, planJSON, err := approval.PlanDigest(result.Plan)
	if err != nil {
		return err
	}
	if err := writeFile(*outPath, planJSON, 0o600); err != nil {
		return err
	}
	if *reportPath == "" {
		*reportPath = strings.TrimSuffix(*outPath, filepath.Ext(*outPath)) + ".review.md"
	}
	reportBody := reviewMarkdown(result.Plan, report, digest, result.Model, result.Usage, result.Telemetry)
	if err := writeFile(*reportPath, []byte(reportBody), 0o600); err != nil {
		return err
	}
	fmt.Printf("draft: %s\nreview: %s\nplan sha256: %s\nmodel: %s\n", *outPath, *reportPath, digest, result.Model)
	if !report.HardValid {
		return fmt.Errorf("generated draft failed validation; see %s", *reportPath)
	}
	return nil
}

func runApprove(args []string) error {
	flags := flag.NewFlagSet("approve", flag.ContinueOnError)
	openapiPath := flags.String("openapi", "", "OpenAPI JSON or YAML file")
	planPath := flags.String("plan", "", "operator-reviewed plan JSON")
	configPath := flags.String("config", "", "reviewed service configuration JSON")
	outDir := flags.String("out-dir", "bundle", "reviewed bundle directory")
	reviewer := flags.String("reviewer", "", "operator name for the attestation")
	reviewedSHA := flags.String("reviewed-sha256", "", "canonical plan digest printed by plan")
	acknowledgeQuality := flags.Bool("acknowledge-quality-warnings", false, "explicitly acknowledge non-blocking quality warnings")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *openapiPath == "" || *planPath == "" || *configPath == "" || *reviewer == "" || *reviewedSHA == "" {
		return fmt.Errorf("approve requires --openapi, --plan, --config, --reviewer, and --reviewed-sha256")
	}
	openapiData, err := os.ReadFile(*openapiPath)
	if err != nil {
		return err
	}
	spec, err := openapi.Parse(openapiData)
	if err != nil {
		return err
	}
	planData, err := os.ReadFile(*planPath)
	if err != nil {
		return err
	}
	var plan model.Plan
	if err := jsonUnmarshalStrict(planData, &plan); err != nil {
		return fmt.Errorf("decode reviewed plan: %w", err)
	}
	digest, _, err := approval.PlanDigest(plan)
	if err != nil {
		return err
	}
	if !strings.EqualFold(digest, *reviewedSHA) {
		return fmt.Errorf("reviewed plan digest does not match (got %s)", digest)
	}
	configData, err := os.ReadFile(*configPath)
	if err != nil {
		return err
	}
	cfg, err := config.Parse(configData)
	if err != nil {
		return err
	}
	preflight := validation.Validate(plan, spec, cfg)
	if !preflight.HardValid {
		return fmt.Errorf("plan validation failed: %s", validationSummary(preflight))
	}
	if !preflight.QualityValid && !*acknowledgeQuality {
		return fmt.Errorf("plan has quality warnings; review them and pass --acknowledge-quality-warnings to approve")
	}
	artifacts, report, err := approval.Build(plan, spec, cfg, configData, *reviewer, time.Now())
	if err != nil {
		return fmt.Errorf("%w: %s", err, validationSummary(report))
	}
	if err := os.MkdirAll(*outDir, 0o750); err != nil {
		return err
	}
	files := map[string][]byte{"plan.json": artifacts.Plan, "config.json": artifacts.Config, "discovery.json": artifacts.Discovery, "activation.json": artifacts.Activation}
	for name, data := range files {
		if err := writeFile(filepath.Join(*outDir, name), data, 0o600); err != nil {
			return err
		}
	}
	fmt.Printf("approved bundle: %s\nplan sha256: %s\n", *outDir, digest)
	return nil
}

func runServe(args []string) error {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	bundleDir := flags.String("bundle", "bundle", "approved bundle directory")
	check := flags.Bool("check", false, "verify bundle and exit")
	if err := flags.Parse(args); err != nil {
		return err
	}
	read := func(name string) ([]byte, error) { return os.ReadFile(filepath.Join(*bundleDir, name)) }
	planData, err := read("plan.json")
	if err != nil {
		return err
	}
	configData, err := read("config.json")
	if err != nil {
		return err
	}
	discoveryData, err := read("discovery.json")
	if err != nil {
		return err
	}
	activationData, err := read("activation.json")
	if err != nil {
		return err
	}
	plan, cfg, err := approval.Verify(planData, configData, discoveryData, activationData)
	if err != nil {
		return err
	}
	if *check {
		service, checkErr := runtime.New(runtime.Options{
			Plan: plan, Config: cfg, Discovery: discoveryData,
			SessionKey: []byte("bundle-check-session-key-0123456789"),
			CanaryKey:  []byte("bundle-check-canary-key-9876543210"),
		})
		if checkErr != nil {
			return checkErr
		}
		service.Close()
		fmt.Println("bundle verified")
		return nil
	}
	sessionKey, err := signingKey(cfg.SessionKeyEnv)
	if err != nil {
		return err
	}
	canaryKey, err := signingKey(cfg.CanaryKeyEnv)
	if err != nil {
		return err
	}
	webhookAuth := ""
	if cfg.Webhook.Enabled && cfg.Webhook.AuthHeaderEnv != "" {
		webhookAuth = os.Getenv(cfg.Webhook.AuthHeaderEnv)
		if webhookAuth == "" {
			return fmt.Errorf("webhook auth environment variable %s is unset", cfg.Webhook.AuthHeaderEnv)
		}
	}
	logs, err := telemetry.Open(cfg.Telemetry.AuditPath, cfg.Telemetry.AlertPath)
	if err != nil {
		return err
	}
	service, err := runtime.New(runtime.Options{Plan: plan, Config: cfg, Discovery: discoveryData, SessionKey: sessionKey, CanaryKey: canaryKey, WebhookAuth: webhookAuth, Telemetry: logs})
	if err != nil {
		if logs != nil {
			logs.Close()
		}
		return err
	}
	defer service.Close()
	proxyServer := &http.Server{Addr: cfg.Listen, Handler: service.Handler(), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 1 << 20}
	controlServer := &http.Server{Addr: cfg.ControlListen, Handler: service.ControlHandler(), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second}
	errorsChannel := make(chan error, 2)
	go func() { errorsChannel <- proxyServer.ListenAndServe() }()
	go func() { errorsChannel <- controlServer.ListenAndServe() }()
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
	_ = proxyServer.Shutdown(ctx)
	_ = controlServer.Shutdown(ctx)
	return nil
}

func writeFile(path string, data []byte, mode os.FileMode) error {
	directory := filepath.Dir(path)
	if directory != "." {
		if err := os.MkdirAll(directory, 0o750); err != nil {
			return err
		}
	}
	return os.WriteFile(path, data, mode)
}

func reviewMarkdown(plan model.Plan, report validation.Report, digest, modelName string, usage planner.Usage, telemetry planner.GenerationTelemetry) string {
	var builder strings.Builder
	builder.WriteString("# Deception Plan Review\n\n")
	fmt.Fprintf(&builder, "- Plan SHA-256: `%s`\n- Planner model: `%s`\n- Token usage: %d prompt / %d completion / %d total\n- Generation duration: %d ms\n- Validation: %s\n\n", digest, modelName, usage.PromptTokens, usage.CompletionTokens, usage.TotalTokens, telemetry.DurationMilliseconds, validationSummary(report))
	builder.WriteString("## Operations\n\n")
	for _, operation := range plan.Operations {
		fmt.Fprintf(&builder, "- `%s` %s `%s` (%s, `%s`) — %s\n", operation.Kind, operation.Method, operation.Path, operation.Action, operation.ID, operation.Description)
	}
	if len(report.Findings) > 0 {
		builder.WriteString("\n## Validation findings\n\n")
		for _, finding := range report.Findings {
			fmt.Fprintf(&builder, "- `%s`: %s\n", finding.Path, finding.Message)
		}
	}
	if len(telemetry.Attempts) > 0 {
		builder.WriteString("\n## Planner attempts\n\n")
		for _, attempt := range telemetry.Attempts {
			fmt.Fprintf(&builder, "- Attempt %d (%s): `%s`, %d ms, %d prompt / %d completion tokens", attempt.Number, attempt.Phase, attempt.Outcome, attempt.LatencyMilliseconds, attempt.Usage.PromptTokens, attempt.Usage.CompletionTokens)
			if attempt.Usage.CostUSD != nil {
				fmt.Fprintf(&builder, ", $%.6f", *attempt.Usage.CostUSD)
			}
			if attempt.HTTPStatus != 0 {
				fmt.Fprintf(&builder, ", HTTP %d", attempt.HTTPStatus)
			}
			if attempt.FinishReason != "" {
				fmt.Fprintf(&builder, ", finish `%s`", attempt.FinishReason)
			}
			if attempt.ProviderRequestID != "" {
				fmt.Fprintf(&builder, ", request `%s`", attempt.ProviderRequestID)
			}
			if len(attempt.ValidationCategories) > 0 {
				fmt.Fprintf(&builder, ", categories `%s`", strings.Join(attempt.ValidationCategories, ","))
			}
			if attempt.CorrectedCount > 0 || attempt.IntroducedCount > 0 {
				fmt.Fprintf(&builder, ", corrected %d / introduced %d", attempt.CorrectedCount, attempt.IntroducedCount)
			}
			if attempt.Error != "" {
				fmt.Fprintf(&builder, ", error: %s", attempt.Error)
			}
			builder.WriteString("\n")
		}
	}
	builder.WriteString("\nReview or edit the JSON plan, then approve its printed digest explicitly.\n")
	return builder.String()
}

func validationSummary(report validation.Report) string {
	if report.HardValid && report.QualityValid {
		return "valid"
	}
	if report.HardValid {
		return fmt.Sprintf("valid with %d quality warning(s)", len(report.Findings))
	}
	return fmt.Sprintf("invalid (%d finding(s))", len(report.Findings))
}

func jsonUnmarshalStrict(data []byte, target any) error {
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("JSON contains trailing data")
	}
	return nil
}

func signingKey(environmentName string) ([]byte, error) {
	value := os.Getenv(environmentName)
	if value == "" {
		return nil, fmt.Errorf("signing key environment variable %s is unset", environmentName)
	}
	key, err := canary.ParseKey(value)
	if err != nil {
		return nil, fmt.Errorf("signing key %s: %w", environmentName, err)
	}
	return key, nil
}
