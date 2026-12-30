package management

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/lixiannn/otterly-deceptive/internal/approval"
	"github.com/lixiannn/otterly-deceptive/internal/model"
)

type Store struct {
	root    string
	mu      sync.RWMutex
	items   map[string]*storedWorkspace
	jobs    map[string]*storedJob
	auditMu sync.Mutex
	now     func() time.Time
}

type storedWorkspace struct {
	workspace Workspace
	openapi   []byte
}

type storedJob struct {
	job GenerationJob
}

func NewStore(root string) (*Store, error) {
	if root == "" {
		return nil, errors.New("management data directory is required")
	}
	if err := os.MkdirAll(filepath.Join(root, "workspaces"), 0o750); err != nil {
		return nil, err
	}
	store := &Store{root: root, items: map[string]*storedWorkspace{}, jobs: map[string]*storedJob{}, now: time.Now}
	if err := store.load(); err != nil {
		return nil, err
	}
	return store, nil
}

func (s *Store) load() error {
	entries, err := os.ReadDir(filepath.Join(s.root, "workspaces"))
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		dir := filepath.Join(s.root, "workspaces", entry.Name())
		data, err := os.ReadFile(filepath.Join(dir, "workspace.json"))
		if err != nil {
			continue
		}
		var workspace Workspace
		if err := json.Unmarshal(data, &workspace); err != nil {
			return fmt.Errorf("load workspace %s: %w", entry.Name(), err)
		}
		openapiData, _ := os.ReadFile(filepath.Join(dir, "openapi"))
		s.items[workspace.ID] = &storedWorkspace{workspace: workspace, openapi: openapiData}
	}
	jobDir := filepath.Join(s.root, "jobs")
	jobEntries, _ := os.ReadDir(jobDir)
	for _, entry := range jobEntries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(jobDir, entry.Name()))
		if err != nil {
			continue
		}
		var job GenerationJob
		if json.Unmarshal(data, &job) != nil {
			continue
		}
		if job.Status == "succeeded" && job.Validation != nil && !job.Validation.Valid {
			job.Status = "failed"
			job.Error = validationFailureMessage(*job.Validation)
			_ = s.persistJob(job)
		}
		if job.Status == "queued" || job.Status == "running" {
			job.Status = "interrupted"
			job.Error = "management service restarted before generation completed"
			job.FinishedAt = s.timestamp()
			_ = s.persistJob(job)
		}
		s.jobs[job.ID] = &storedJob{job: job}
	}
	return nil
}

func (s *Store) timestamp() string { return s.now().UTC().Format(time.RFC3339Nano) }

func (s *Store) writable() error {
	file, err := os.CreateTemp(s.root, ".health-*")
	if err != nil {
		return err
	}
	name := file.Name()
	_ = file.Close()
	return os.Remove(name)
}

func (s *Store) listWorkspaces() []WorkspaceSummary {
	s.mu.RLock()
	defer s.mu.RUnlock()
	items := make([]WorkspaceSummary, 0, len(s.items))
	for _, stored := range s.items {
		items = append(items, summarizeWorkspace(stored))
	}
	sort.Slice(items, func(i, j int) bool { return items[i].UpdatedAt > items[j].UpdatedAt })
	return items
}

func summarizeWorkspace(stored *storedWorkspace) WorkspaceSummary {
	workspace := stored.workspace
	summary := WorkspaceSummary{
		ID: workspace.ID, Name: workspace.Name, Revision: workspace.Revision, UpdatedAt: workspace.UpdatedAt,
		PlanState: "none",
	}
	if workspace.OpenAPI != nil {
		summary.Title = workspace.OpenAPI.Title
		summary.GenuineOperationCount = workspace.OpenAPI.OperationCount
	}
	if len(workspace.ServiceConfig) > 0 {
		var service struct {
			Origin string `json:"origin"`
		}
		if json.Unmarshal(workspace.ServiceConfig, &service) == nil {
			summary.Origin = service.Origin
		}
	}
	if len(workspace.Plan) == 0 {
		return summary
	}
	summary.PlanState = "draft"
	var plan model.Plan
	if err := json.Unmarshal(workspace.Plan, &plan); err != nil {
		return summary
	}
	for _, operation := range plan.Operations {
		if operation.Kind == "decoy" {
			summary.ProposedDecoyCount++
		}
	}
	planDigest, _, err := approval.PlanDigest(plan)
	if err == nil && len(workspace.Bundles) > 0 {
		configDigest := digestBytes(compactJSON(workspace.ServiceConfig))
		openapiDigest := digestBytes(stored.openapi)
		for _, bundle := range workspace.Bundles {
			if bundle.PlanSHA256 == planDigest && bundle.ConfigSHA256 == configDigest && bundle.OpenAPISHA256 == openapiDigest {
				summary.PlanState = "approved"
				return summary
			}
		}
	}
	if workspace.Validation != nil && workspace.Validation.InputHash == inputHash(stored.openapi, workspace.ServiceConfig, workspace.Plan) {
		if workspace.Validation.Report.Valid {
			summary.PlanState = "validated"
		} else {
			summary.PlanState = "invalid"
		}
	}
	return summary
}

func (s *Store) getWorkspace(id string) (*Workspace, []byte, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	stored, ok := s.items[id]
	if !ok {
		return nil, nil, false
	}
	workspace := cloneWorkspace(stored.workspace)
	return &workspace, append([]byte(nil), stored.openapi...), true
}

func (s *Store) createWorkspace(name string) (Workspace, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.timestamp()
	workspace := Workspace{
		Version: workspaceVersion, ID: randomID(12), Name: strings.TrimSpace(name), Revision: 1,
		CreatedAt: now, UpdatedAt: now, Bundles: []BundleSummary{},
	}
	if workspace.Name == "" {
		workspace.Name = "Untitled application"
	}
	if len(workspace.Name) > 80 {
		return Workspace{}, errors.New("workspace name must be 80 characters or fewer")
	}
	stored := &storedWorkspace{workspace: workspace}
	if err := s.persistWorkspace(stored); err != nil {
		return Workspace{}, err
	}
	s.items[workspace.ID] = stored
	return cloneWorkspace(workspace), nil
}

func (s *Store) mutateWorkspace(id string, expected uint64, mutate func(*storedWorkspace) error) (Workspace, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	stored, ok := s.items[id]
	if !ok {
		return Workspace{}, ErrNotFound
	}
	if expected != 0 && stored.workspace.Revision != expected {
		return Workspace{}, ErrConflict
	}
	if mutate == nil {
		return cloneWorkspace(stored.workspace), nil
	}
	candidate := &storedWorkspace{workspace: cloneWorkspace(stored.workspace), openapi: append([]byte(nil), stored.openapi...)}
	if err := mutate(candidate); err != nil {
		return Workspace{}, err
	}
	candidate.workspace.Revision++
	candidate.workspace.UpdatedAt = s.timestamp()
	if err := s.persistWorkspace(candidate); err != nil {
		return Workspace{}, err
	}
	stored.workspace = candidate.workspace
	stored.openapi = candidate.openapi
	return cloneWorkspace(stored.workspace), nil
}

func (s *Store) deleteWorkspace(id string, expected uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	stored, ok := s.items[id]
	if !ok {
		return ErrNotFound
	}
	if expected != 0 && stored.workspace.Revision != expected {
		return ErrConflict
	}
	if err := os.RemoveAll(filepath.Join(s.root, "workspaces", id)); err != nil {
		return err
	}
	for _, bundle := range stored.workspace.Bundles {
		if err := os.RemoveAll(filepath.Join(s.root, "bundles", bundle.ID)); err != nil {
			return err
		}
	}
	for jobID, job := range s.jobs {
		if job.job.WorkspaceID != id {
			continue
		}
		delete(s.jobs, jobID)
		_ = os.Remove(filepath.Join(s.root, "jobs", jobID+".json"))
	}
	delete(s.items, id)
	return nil
}

func (s *Store) persistWorkspace(stored *storedWorkspace) error {
	dir := filepath.Join(s.root, "workspaces", stored.workspace.ID)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	if len(stored.openapi) > 0 {
		if err := writeAtomic(filepath.Join(dir, "openapi"), stored.openapi, 0o600); err != nil {
			return err
		}
	}
	data, err := json.MarshalIndent(stored.workspace, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, "workspace.json"), append(data, '\n'), 0o600)
}

func (s *Store) persistJob(job GenerationJob) error {
	dir := filepath.Join(s.root, "jobs")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	data, err := json.MarshalIndent(job, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, job.ID+".json"), append(data, '\n'), 0o600)
}

func (s *Store) saveJob(job GenerationJob) {
	s.mu.Lock()
	s.jobs[job.ID] = &storedJob{job: job}
	_ = s.persistJob(job)
	s.mu.Unlock()
}

func (s *Store) reserveJob(job GenerationJob) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, stored := range s.jobs {
		if stored.job.WorkspaceID == job.WorkspaceID && (stored.job.Status == "queued" || stored.job.Status == "running") {
			return false
		}
	}
	s.jobs[job.ID] = &storedJob{job: job}
	if err := s.persistJob(job); err != nil {
		delete(s.jobs, job.ID)
		return false
	}
	return true
}

func (s *Store) getJob(workspaceID, jobID string) (GenerationJob, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	stored, ok := s.jobs[jobID]
	if !ok || stored.job.WorkspaceID != workspaceID {
		return GenerationJob{}, false
	}
	return stored.job, true
}

func (s *Store) listJobs(workspaceID string) []GenerationJob {
	s.mu.RLock()
	defer s.mu.RUnlock()
	items := []GenerationJob{}
	for _, stored := range s.jobs {
		if stored.job.WorkspaceID == workspaceID {
			items = append(items, stored.job)
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].CreatedAt > items[j].CreatedAt })
	return items
}

func (s *Store) hasActiveJob(workspaceID string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, stored := range s.jobs {
		if stored.job.WorkspaceID == workspaceID && (stored.job.Status == "queued" || stored.job.Status == "running") {
			return true
		}
	}
	return false
}

func (s *Store) appendAudit(event AuditEvent) {
	if event.Timestamp == "" {
		event.Timestamp = s.timestamp()
	}
	data, err := json.Marshal(event)
	if err != nil {
		return
	}
	data = append(data, '\n')
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	file, err := os.OpenFile(filepath.Join(s.root, "management-audit.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err == nil {
		_, _ = file.Write(data)
		_ = file.Close()
	}
}

func (s *Store) managementAudit(limit, offset int, search string) []AuditEvent {
	file, err := os.Open(filepath.Join(s.root, "management-audit.jsonl"))
	if err != nil {
		return []AuditEvent{}
	}
	defer file.Close()
	events := []AuditEvent{}
	scanner := newLineScanner(file)
	for scanner.Scan() {
		var event AuditEvent
		if json.Unmarshal(scanner.Bytes(), &event) == nil {
			events = append(events, event)
		}
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	search = strings.ToLower(strings.TrimSpace(search))
	for left, right := 0, len(events)-1; left < right; left, right = left+1, right-1 {
		events[left], events[right] = events[right], events[left]
	}
	page := make([]AuditEvent, 0, limit)
	for _, event := range events {
		if search != "" {
			data, _ := json.Marshal(event)
			if !strings.Contains(strings.ToLower(string(data)), search) {
				continue
			}
		}
		if offset > 0 {
			offset--
			continue
		}
		page = append(page, event)
		if len(page) == limit {
			break
		}
	}
	return page
}

func cloneWorkspace(workspace Workspace) Workspace {
	data, _ := json.Marshal(workspace)
	var clone Workspace
	_ = json.Unmarshal(data, &clone)
	if clone.Bundles == nil {
		clone.Bundles = []BundleSummary{}
	}
	return clone
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".otterly-*")
	if err != nil {
		return err
	}
	name := temp.Name()
	defer os.Remove(name)
	if err := temp.Chmod(mode); err != nil {
		temp.Close()
		return err
	}
	if _, err := temp.Write(data); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func randomID(bytes int) string {
	data := make([]byte, bytes)
	if _, err := rand.Read(data); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(data)
}

func digestBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func compactJSON(data []byte) []byte {
	var compacted bytes.Buffer
	if err := json.Compact(&compacted, data); err != nil {
		return data
	}
	return compacted.Bytes()
}

func inputHash(openapi, config, plan []byte) string {
	hash := sha256.New()
	for _, data := range [][]byte{openapi, compactJSON(config), compactJSON(plan)} {
		_, _ = fmt.Fprintf(hash, "%d:", len(data))
		_, _ = hash.Write(data)
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func generationHash(openapi, config, plannerConfig []byte) string {
	hash := sha256.New()
	for _, data := range [][]byte{openapi, compactJSON(config), compactJSON(plannerConfig)} {
		_, _ = fmt.Fprintf(hash, "%d:", len(data))
		_, _ = hash.Write(data)
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func readLimited(reader io.Reader, limit int64) ([]byte, error) {
	limited := io.LimitReader(reader, limit+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("request body is too large")
	}
	return data, nil
}

var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("workspace revision does not match")
)
