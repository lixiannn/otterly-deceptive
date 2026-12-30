package management

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/lixiannn/otterly-deceptive/internal/evidence"
)

type TelemetryReader struct{ root string }

type TelemetryAlert struct {
	evidence.Alert
	Source string `json:"source"`
}

type TelemetryAudit struct {
	Timestamp             string   `json:"timestamp"`
	RequestID             string   `json:"request_id"`
	Method                string   `json:"method"`
	Route                 string   `json:"route"`
	OperationID           string   `json:"operation_id"`
	DecoyID               string   `json:"decoy_id"`
	Decision              string   `json:"decision"`
	Mode                  string   `json:"mode"`
	SessionID             string   `json:"session_id"`
	CanaryLinkedSession   string   `json:"canary_linked_session"`
	CanaryID              string   `json:"canary_id"`
	CanaryIDs             []string `json:"canary_ids"`
	CredentialPurpose     string   `json:"credential_purpose"`
	CredentialSource      string   `json:"credential_source"`
	OperationKind         string   `json:"operation_kind"`
	EvidenceStage         string   `json:"evidence_stage"`
	DecoyExposed          bool     `json:"decoy_exposed"`
	MeaningfulInteraction bool     `json:"meaningful_interaction"`
	ConfirmedDeception    bool     `json:"confirmed_deception"`
	ScanComplete          bool     `json:"scan_complete"`
	Hypothetical          bool     `json:"hypothetical"`
	Source                string   `json:"source"`
}

type TelemetryQuery struct {
	Source         string
	Severity       string
	EvidenceSource string
	Decision       string
	EvidenceStage  string
	Search         string
	Limit          int
	Offset         int
}

type TelemetryResult[T any] struct {
	Items []T `json:"items"`

	Skipped int `json:"skipped_lines"`
}

func (r *TelemetryReader) Sources() []string {
	if r.root == "" {
		return []string{}
	}
	entries, err := os.ReadDir(r.root)
	if err != nil {
		return []string{}
	}
	sources := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			sources = append(sources, entry.Name())
		}
	}
	sort.Strings(sources)
	return sources
}

func (r *TelemetryReader) Alerts(query TelemetryQuery) TelemetryResult[TelemetryAlert] {
	query, err := normalizeTelemetryQuery(query)
	if err != nil {
		return TelemetryResult[TelemetryAlert]{Items: []TelemetryAlert{}}
	}
	result := TelemetryResult[TelemetryAlert]{Items: []TelemetryAlert{}}
	for _, source := range r.selectedSources(query.Source) {
		file, openErr := os.Open(filepath.Join(r.root, source, "alerts.jsonl"))
		if openErr != nil {
			continue
		}
		scanner := newLineScanner(file)
		for scanner.Scan() {
			var alert TelemetryAlert
			if json.Unmarshal(scanner.Bytes(), &alert) != nil {
				result.Skipped++
				continue
			}
			alert.Source = source
			if !matchesSearch(query.Search, alert) {
				continue
			}
			if !strings.EqualFold(alert.Severity, query.Severity) && query.Severity != "" {
				continue
			}
			if !hasEvidenceSource(alert.Evidence, query.EvidenceSource) {
				continue
			}
			result.Items = append(result.Items, alert)
		}
		_ = file.Close()
	}
	result.Items = newestPage(result.Items, query.Offset, query.Limit, func(alert TelemetryAlert) string { return alert.Timestamp })
	return result
}

func (r *TelemetryReader) Audit(query TelemetryQuery) TelemetryResult[TelemetryAudit] {
	query, err := normalizeTelemetryQuery(query)
	if err != nil {
		return TelemetryResult[TelemetryAudit]{Items: []TelemetryAudit{}}
	}
	result := TelemetryResult[TelemetryAudit]{Items: []TelemetryAudit{}}
	for _, source := range r.selectedSources(query.Source) {
		file, openErr := os.Open(filepath.Join(r.root, source, "audit.jsonl"))
		if openErr != nil {
			continue
		}
		scanner := newLineScanner(file)
		for scanner.Scan() {
			var event TelemetryAudit
			if json.Unmarshal(scanner.Bytes(), &event) != nil {
				result.Skipped++
				continue
			}
			event.Source = source
			if !matchesSearch(query.Search, event) {
				continue
			}
			if query.Decision != "" && !strings.EqualFold(event.Decision, query.Decision) {
				continue
			}
			if query.EvidenceStage != "" && !strings.EqualFold(event.EvidenceStage, query.EvidenceStage) {
				continue
			}
			result.Items = append(result.Items, event)
		}
		_ = file.Close()
	}
	result.Items = newestPage(result.Items, query.Offset, query.Limit, func(event TelemetryAudit) string { return event.Timestamp })
	return result
}

func (r *TelemetryReader) selectedSources(wanted string) []string {
	sources := r.Sources()
	if wanted == "" {
		return sources
	}
	for _, source := range sources {
		if source == wanted {
			return []string{source}
		}
	}
	return nil
}

func normalizeTelemetryQuery(query TelemetryQuery) (TelemetryQuery, error) {
	query.Search = strings.TrimSpace(query.Search)
	if len(query.Search) > 200 {
		query.Search = query.Search[:200]
	}
	if query.Limit <= 0 {
		query.Limit = 50
	}
	if query.Limit > 200 {
		query.Limit = 200
	}
	if query.Offset < 0 || query.Offset > 10000 {
		return TelemetryQuery{}, os.ErrInvalid
	}
	return query, nil
}

func matchesSearch[T any](search string, value T) bool {
	if search == "" {
		return true
	}
	data, err := json.Marshal(value)
	return err == nil && strings.Contains(strings.ToLower(string(data)), strings.ToLower(search))
}

func hasEvidenceSource(evidence []evidence.EvidenceCount, wanted string) bool {
	if wanted == "" {
		return true
	}
	for _, count := range evidence {
		if strings.EqualFold(count.Source, wanted) {
			return true
		}
	}
	return false
}

func newestPage[T any](items []T, offset, limit int, timestamp func(T) string) []T {
	sort.SliceStable(items, func(i, j int) bool { return timestamp(items[i]) > timestamp(items[j]) })
	if offset >= len(items) {
		return []T{}
	}
	end := offset + limit
	if end > len(items) {
		end = len(items)
	}
	return items[offset:end]
}

func newLineScanner(file *os.File) *bufio.Scanner {
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	return scanner
}
