package approval

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/lixiannn/otterly-deceptive/internal/config"
	"github.com/lixiannn/otterly-deceptive/internal/discovery"
	"github.com/lixiannn/otterly-deceptive/internal/model"
	"github.com/lixiannn/otterly-deceptive/internal/validation"
)

type Artifacts struct {
	Plan       []byte
	Config     []byte
	Discovery  []byte
	Activation []byte
}

func Build(plan model.Plan, spec model.Spec, cfg config.Service, configJSON []byte, reviewedBy string, now time.Time) (Artifacts, validation.Report, error) {
	report := validation.Validate(plan, spec, cfg)
	if !report.Valid {
		return Artifacts{}, report, fmt.Errorf("deception plan validation failed")
	}
	if reviewedBy == "" {
		return Artifacts{}, report, fmt.Errorf("reviewer name is required")
	}
	document, err := discovery.Build(spec, plan)
	if err != nil {
		return Artifacts{}, report, err
	}
	planJSON, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return Artifacts{}, report, err
	}
	planJSON = append(planJSON, '\n')
	manifest := model.Approval{
		Version:         1,
		PlanSHA256:      digest(planJSON),
		ConfigSHA256:    digest(configJSON),
		DiscoverySHA256: digest(document),
		OpenAPISHA256:   spec.SourceSHA256,
		ReviewedBy:      reviewedBy,
		ApprovedAt:      now.UTC().Format(time.RFC3339),
	}
	activation, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return Artifacts{}, report, err
	}
	return Artifacts{Plan: planJSON, Config: append([]byte(nil), configJSON...), Discovery: document, Activation: append(activation, '\n')}, report, nil
}

func PlanDigest(plan model.Plan) (string, []byte, error) {
	planJSON, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return "", nil, err
	}
	planJSON = append(planJSON, '\n')
	return digest(planJSON), planJSON, nil
}

func Verify(planJSON, configJSON, discoveryJSON, activationJSON []byte) (model.Plan, config.Service, error) {
	var manifest model.Approval
	if err := decodeStrict(activationJSON, &manifest); err != nil {
		return model.Plan{}, config.Service{}, fmt.Errorf("decode activation: %w", err)
	}
	if manifest.Version != 1 {
		return model.Plan{}, config.Service{}, fmt.Errorf("unsupported activation version")
	}
	if manifest.ReviewedBy == "" || manifest.ApprovedAt == "" {
		return model.Plan{}, config.Service{}, fmt.Errorf("activation is missing operator approval details")
	}
	checks := []struct {
		name, expected string
		data           []byte
	}{
		{"plan", manifest.PlanSHA256, planJSON},
		{"config", manifest.ConfigSHA256, configJSON},
		{"discovery", manifest.DiscoverySHA256, discoveryJSON},
	}
	for _, check := range checks {
		if digest(check.data) != check.expected {
			return model.Plan{}, config.Service{}, fmt.Errorf("approved %s digest does not match bundle", check.name)
		}
	}
	var plan model.Plan
	if err := decodeStrict(planJSON, &plan); err != nil {
		return model.Plan{}, config.Service{}, fmt.Errorf("decode approved plan: %w", err)
	}
	var discoveryDocument map[string]any
	if err := decodeStrict(discoveryJSON, &discoveryDocument); err != nil || discoveryDocument == nil {
		return model.Plan{}, config.Service{}, fmt.Errorf("decode approved discovery document")
	}
	cfg, err := config.Parse(configJSON)
	if err != nil {
		return model.Plan{}, config.Service{}, err
	}
	return plan, cfg, nil
}

func decodeStrict(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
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

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
