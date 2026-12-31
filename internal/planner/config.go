package planner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"
)

type FileConfig struct {
	Provider                string            `json:"provider"`
	BaseURL                 string            `json:"base_url"`
	Model                   string            `json:"model"`
	APIKeyEnv               string            `json:"api_key_env,omitempty"`
	HeadersEnv              map[string]string `json:"headers_env,omitempty"`
	ResponseFormat          string            `json:"response_format"`
	MaxOutputTokens         int               `json:"max_output_tokens"`
	Complexity              string            `json:"complexity,omitempty"`
	ReasoningEffort         string            `json:"reasoning_effort,omitempty"`
	Timeout                 string            `json:"timeout"`
	MaxRetries              int               `json:"max_retries"`
	RequestBudget           json.RawMessage   `json:"request_budget,omitempty"`
	GenerationBudget        json.RawMessage   `json:"generation_budget,omitempty"`
	InputCostPerMillionUSD  json.RawMessage   `json:"input_cost_per_million_usd,omitempty"`
	OutputCostPerMillionUSD json.RawMessage   `json:"output_cost_per_million_usd,omitempty"`
}

type Config struct {
	BaseURL         string
	Model           string
	APIKey          string
	Headers         map[string]string
	ResponseFormat  string
	MaxOutputTokens int
	Complexity      string
	ReasoningEffort string
	Timeout         time.Duration
	MaxRetries      int
}

func ParseConfig(data []byte) (FileConfig, error) {
	var cfg FileConfig
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		return FileConfig{}, fmt.Errorf("decode planner config: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return FileConfig{}, fmt.Errorf("planner config contains trailing data")
	}
	cfg.BaseURL = trimPlannerText(cfg.BaseURL)
	cfg.Model = trimPlannerText(cfg.Model)
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(data, &fields)
	if cfg.Provider != "openai-compatible" {
		return FileConfig{}, fmt.Errorf("provider must be openai-compatible")
	}
	parsed, err := url.Parse(cfg.BaseURL)
	if err != nil || !parsed.IsAbs() || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.User != nil {
		return FileConfig{}, fmt.Errorf("base_url must be an absolute http or https URL without user info")
	}
	if cfg.Model == "" {
		return FileConfig{}, fmt.Errorf("model is required")
	}
	if cfg.ResponseFormat == "" {
		cfg.ResponseFormat = "json_schema"
	}
	if cfg.ResponseFormat != "json_schema" && cfg.ResponseFormat != "json_object" && cfg.ResponseFormat != "none" {
		return FileConfig{}, fmt.Errorf("response_format must be json_schema, json_object, or none")
	}
	if cfg.Complexity == "" {
		cfg.Complexity = "coherent"
	}
	if cfg.Complexity != "compact" && cfg.Complexity != "coherent" && cfg.Complexity != "workflow" {
		return FileConfig{}, fmt.Errorf("complexity must be compact, coherent, or workflow")
	}
	switch cfg.ReasoningEffort {
	case "", "none", "minimal", "low", "medium", "high", "max":
	default:
		return FileConfig{}, fmt.Errorf("reasoning_effort must be none, minimal, low, medium, high, or max")
	}
	if _, exists := fields["max_output_tokens"]; !exists {
		cfg.MaxOutputTokens = 100000
	}
	if cfg.MaxOutputTokens < 256 || cfg.MaxOutputTokens > 128000 {
		return FileConfig{}, fmt.Errorf("max_output_tokens is out of range")
	}
	if cfg.Timeout == "" {
		cfg.Timeout = "10m"
	}
	if parsedTimeout, err := time.ParseDuration(cfg.Timeout); err != nil || parsedTimeout <= 0 {
		return FileConfig{}, fmt.Errorf("timeout must be a positive duration")
	}
	if _, exists := fields["max_retries"]; !exists {
		cfg.MaxRetries = 3
	}
	if cfg.MaxRetries < 0 || cfg.MaxRetries > 3 {
		return FileConfig{}, fmt.Errorf("max_retries must be between 0 and 3")
	}
	return cfg, nil
}

func trimPlannerText(value string) string {
	value = strings.TrimSpace(value)
	value = strings.Trim(value, "\u200b\u200c\u200d\u2060\ufeff")
	return strings.TrimSpace(value)
}

func ResolveConfig(cfg FileConfig, getenv func(string) string) (Config, error) {
	timeout, _ := time.ParseDuration(cfg.Timeout)
	resolved := Config{
		BaseURL: strings.TrimRight(cfg.BaseURL, "/"), Model: cfg.Model,
		ResponseFormat: cfg.ResponseFormat, MaxOutputTokens: cfg.MaxOutputTokens,
		Complexity: cfg.Complexity, ReasoningEffort: cfg.ReasoningEffort,
		Timeout: timeout, MaxRetries: cfg.MaxRetries, Headers: map[string]string{},
	}
	if cfg.APIKeyEnv != "" {
		resolved.APIKey = getenv(cfg.APIKeyEnv)
		if resolved.APIKey == "" {
			return Config{}, fmt.Errorf("planner API key environment variable %s is unset", cfg.APIKeyEnv)
		}
	}
	for name, envName := range cfg.HeadersEnv {
		value := getenv(envName)
		if value == "" {
			return Config{}, fmt.Errorf("planner header environment variable %s is unset", envName)
		}
		resolved.Headers[name] = value
	}
	return resolved, nil
}
