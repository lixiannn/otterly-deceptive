package management

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/lixiannn/otterly-deceptive/internal/config"
	internalsruntime "github.com/lixiannn/otterly-deceptive/internal/runtime"
	"github.com/lixiannn/otterly-deceptive/internal/validation"
	dashboardweb "github.com/lixiannn/otterly-deceptive/web"
)

type HTTPOptions struct {
	AllowedHosts []string
}

type validationResponse struct {
	validation.Report
	PlanSHA256 string `json:"plan_sha256"`
}

type approvalResponse struct {
	Bundle    BundleSummary `json:"bundle"`
	Workspace Workspace     `json:"workspace"`
}

func NewHTTPHandler(service *Service, options HTTPOptions) http.Handler {
	allowed := options.AllowedHosts
	if len(allowed) == 0 {
		allowed = []string{"localhost", "127.0.0.1", "::1"}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(writer http.ResponseWriter, request *http.Request) {
		if err := service.store.writable(); err != nil {
			writeError(writer, &UserError{Message: "management storage is unavailable", Status: 503})
			return
		}
		writeJSON(writer, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /api/v1/workspaces", func(writer http.ResponseWriter, request *http.Request) {
		writeJSON(writer, http.StatusOK, service.ListWorkspaces())
	})
	mux.HandleFunc("POST /api/v1/workspaces", func(writer http.ResponseWriter, request *http.Request) {
		if !mutationAllowed(request) {
			writeError(writer, &UserError{Message: "cross-origin mutations are not allowed", Status: 403})
			return
		}
		var payload struct {
			Name string `json:"name"`
		}
		if err := decodeJSONBody(writer, request, 16*1024, &payload); err != nil {
			writeError(writer, err)
			return
		}
		workspace, err := service.CreateWorkspace(payload.Name)
		if err != nil {
			writeError(writer, err)
			return
		}
		writeJSON(writer, http.StatusCreated, workspace)
	})
	mux.HandleFunc("GET /api/v1/workspaces/{id}", func(writer http.ResponseWriter, request *http.Request) {
		workspace, err := service.GetWorkspace(request.PathValue("id"))
		if err != nil {
			writeError(writer, err)
			return
		}
		writeJSON(writer, http.StatusOK, workspace)
	})
	mux.HandleFunc("DELETE /api/v1/workspaces/{id}", func(writer http.ResponseWriter, request *http.Request) {
		if !mutationAllowed(request) {
			writeError(writer, &UserError{Message: "cross-origin mutations are not allowed", Status: 403})
			return
		}
		expected, err := expectedRevision(request)
		if err != nil {
			writeError(writer, err)
			return
		}
		if err := service.DeleteWorkspace(request.PathValue("id"), expected); err != nil {
			writeError(writer, err)
			return
		}
		writer.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("PUT /api/v1/workspaces/{id}/openapi", func(writer http.ResponseWriter, request *http.Request) {
		if !mutationAllowed(request) {
			writeError(writer, &UserError{Message: "cross-origin mutations are not allowed", Status: 403})
			return
		}
		expected, err := expectedRevision(request)
		if err != nil {
			writeError(writer, err)
			return
		}
		data, err := readLimited(request.Body, 4<<20)
		if err != nil {
			writeError(writer, &UserError{Message: err.Error(), Status: 413})
			return
		}
		workspace, err := service.UploadOpenAPI(request.PathValue("id"), expected, request.Header.Get("X-Otterly-Filename"), data)
		if err != nil {
			writeError(writer, err)
			return
		}
		writeJSON(writer, http.StatusOK, workspace)
	})
	mux.HandleFunc("PUT /api/v1/workspaces/{id}/service-config", func(writer http.ResponseWriter, request *http.Request) {
		updateJSONResource(writer, request, service, service.UpdateServiceConfig)
	})
	mux.HandleFunc("PUT /api/v1/workspaces/{id}/planner-config", func(writer http.ResponseWriter, request *http.Request) {
		updateJSONResource(writer, request, service, service.UpdatePlannerConfig)
	})
	mux.HandleFunc("PUT /api/v1/workspaces/{id}/plan", func(writer http.ResponseWriter, request *http.Request) {
		updateJSONResource(writer, request, service, service.UpdatePlan)
	})
	mux.HandleFunc("POST /api/v1/workspaces/{id}/operations/{operationID}/preview", func(writer http.ResponseWriter, request *http.Request) {
		if !mutationAllowed(request) {
			writeError(writer, &UserError{Message: "cross-origin requests are not allowed", Status: 403})
			return
		}
		input := internalsruntime.PreviewInput{}
		raw, err := io.ReadAll(io.LimitReader(request.Body, 1<<20))
		if err != nil {
			writeError(writer, &UserError{Message: "could not read preview input", Status: 400})
			return
		}
		if len(bytes.TrimSpace(raw)) > 0 {
			decoder := json.NewDecoder(bytes.NewReader(raw))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&input); err != nil {
				writeError(writer, &UserError{Message: "preview input must be a JSON object", Status: 400})
				return
			}
		}
		trace, err := service.PreviewOperation(request.PathValue("id"), request.PathValue("operationID"), input)
		if err != nil {
			writeError(writer, err)
			return
		}
		writeJSON(writer, http.StatusOK, trace)
	})
	mux.HandleFunc("POST /api/v1/workspaces/{id}/validate", func(writer http.ResponseWriter, request *http.Request) {
		if !mutationAllowed(request) {
			writeError(writer, &UserError{Message: "cross-origin requests are not allowed", Status: 403})
			return
		}
		report, err := service.Validate(request.PathValue("id"))
		if err != nil {
			writeError(writer, err)
			return
		}
		workspace, _ := service.GetWorkspace(request.PathValue("id"))
		digest := ""
		if workspace.Validation != nil {
			digest = workspace.Validation.PlanSHA256
		}
		writeJSON(writer, http.StatusOK, validationResponse{Report: report, PlanSHA256: digest})
	})
	mux.HandleFunc("POST /api/v1/workspaces/{id}/approvals", func(writer http.ResponseWriter, request *http.Request) {
		if !mutationAllowed(request) {
			writeError(writer, &UserError{Message: "cross-origin mutations are not allowed", Status: 403})
			return
		}
		expected, err := expectedRevision(request)
		if err != nil {
			writeError(writer, err)
			return
		}
		var payload struct {
			Reviewer                   string `json:"reviewer"`
			ReviewedSHA256             string `json:"reviewed_sha256"`
			AcknowledgeQualityWarnings bool   `json:"acknowledge_quality_warnings"`
		}
		if err := decodeJSONBody(writer, request, 16*1024, &payload); err != nil {
			writeError(writer, err)
			return
		}
		bundle, workspace, err := service.Approve(request.PathValue("id"), expected, payload.Reviewer, payload.ReviewedSHA256, payload.AcknowledgeQualityWarnings)
		if err != nil {
			writeError(writer, err)
			return
		}
		writeJSON(writer, http.StatusCreated, approvalResponse{Bundle: bundle, Workspace: workspace})
	})
	mux.HandleFunc("POST /api/v1/workspaces/{id}/plan-jobs", func(writer http.ResponseWriter, request *http.Request) {
		if !mutationAllowed(request) {
			writeError(writer, &UserError{Message: "cross-origin mutations are not allowed", Status: 403})
			return
		}
		expected, err := expectedRevision(request)
		if err != nil {
			writeError(writer, err)
			return
		}
		workspace, err := service.GetWorkspace(request.PathValue("id"))
		if err != nil {
			writeError(writer, err)
			return
		}
		if workspace.Revision != expected {
			writeError(writer, ErrConflict)
			return
		}
		job, err := service.StartGeneration(request.PathValue("id"))
		if err != nil {
			writeError(writer, err)
			return
		}
		writeJSON(writer, http.StatusAccepted, job)
	})
	mux.HandleFunc("POST /api/v1/workspaces/{id}/plan-jobs/{jobID}/repair", func(writer http.ResponseWriter, request *http.Request) {
		if !mutationAllowed(request) {
			writeError(writer, &UserError{Message: "cross-origin mutations are not allowed", Status: 403})
			return
		}
		expected, err := expectedRevision(request)
		if err != nil {
			writeError(writer, err)
			return
		}
		workspace, err := service.GetWorkspace(request.PathValue("id"))
		if err != nil {
			writeError(writer, err)
			return
		}
		if workspace.Revision != expected {
			writeError(writer, ErrConflict)
			return
		}
		job, err := service.StartRepair(request.PathValue("id"), request.PathValue("jobID"))
		if err != nil {
			writeError(writer, err)
			return
		}
		writeJSON(writer, http.StatusAccepted, job)
	})
	mux.HandleFunc("GET /api/v1/workspaces/{id}/plan-jobs", func(writer http.ResponseWriter, request *http.Request) {
		jobs, err := service.ListJobs(request.PathValue("id"))
		if err != nil {
			writeError(writer, err)
			return
		}
		writeJSON(writer, http.StatusOK, jobs)
	})
	mux.HandleFunc("GET /api/v1/workspaces/{id}/plan-jobs/{jobID}", func(writer http.ResponseWriter, request *http.Request) {
		job, err := service.GetJob(request.PathValue("id"), request.PathValue("jobID"))
		if err != nil {
			writeError(writer, err)
			return
		}
		writeJSON(writer, http.StatusOK, job)
	})
	mux.HandleFunc("GET /api/v1/workspaces/{id}/bundles/{bundleID}/download", func(writer http.ResponseWriter, request *http.Request) {
		workspace, err := service.GetWorkspace(request.PathValue("id"))
		if err != nil {
			writeError(writer, err)
			return
		}
		bundleID := request.PathValue("bundleID")
		summary, found := findBundle(workspace.Bundles, bundleID)
		if !found {
			writeError(writer, ErrNotFound)
			return
		}
		archive, err := zipApprovedBundle(service, workspace, summary)
		if err != nil {
			writeError(writer, err)
			return
		}
		service.store.appendAudit(AuditEvent{Action: "bundle.download", WorkspaceID: workspace.ID, BundleID: bundleID, Outcome: "success"})
		writer.Header().Set("Content-Type", "application/zip")
		writer.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", bundleID+".zip"))
		writer.Header().Set("Content-Length", strconv.Itoa(len(archive)))
		writer.WriteHeader(http.StatusOK)
		_, _ = writer.Write(archive)
	})
	mux.HandleFunc("GET /api/v1/workspaces/{id}/bundles/{bundleID}/instructions", func(writer http.ResponseWriter, request *http.Request) {
		workspace, err := service.GetWorkspace(request.PathValue("id"))
		if err != nil {
			writeError(writer, err)
			return
		}
		summary, found := findBundle(workspace.Bundles, request.PathValue("bundleID"))
		if !found {
			writeError(writer, ErrNotFound)
			return
		}
		instructions := deploymentInstructions(workspace, summary)
		writer.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		_, _ = io.WriteString(writer, instructions)
	})
	mux.HandleFunc("GET /api/v1/telemetry/sources", func(writer http.ResponseWriter, request *http.Request) {
		writeJSON(writer, http.StatusOK, service.telemetry.Sources())
	})
	mux.HandleFunc("GET /api/v1/telemetry/alerts", func(writer http.ResponseWriter, request *http.Request) {
		query, err := queryFromRequest(request)
		if err != nil {
			writeError(writer, err)
			return
		}
		writeJSON(writer, http.StatusOK, service.telemetry.Alerts(query))
	})
	mux.HandleFunc("GET /api/v1/telemetry/audit-events", func(writer http.ResponseWriter, request *http.Request) {
		query, err := queryFromRequest(request)
		if err != nil {
			writeError(writer, err)
			return
		}
		writeJSON(writer, http.StatusOK, service.telemetry.Audit(query))
	})
	mux.HandleFunc("GET /api/v1/management-audit", func(writer http.ResponseWriter, request *http.Request) {
		limit, _ := strconv.Atoi(request.URL.Query().Get("limit"))
		offset, _ := strconv.Atoi(request.URL.Query().Get("offset"))
		writeJSON(writer, http.StatusOK, service.store.managementAudit(limit, offset, request.URL.Query().Get("q")))
	})
	mux.HandleFunc("/api/", func(writer http.ResponseWriter, request *http.Request) {
		writeError(writer, ErrNotFound)
	})
	mux.Handle("/", dashboardweb.Handler())

	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
		writer.Header().Set("X-Content-Type-Options", "nosniff")
		writer.Header().Set("X-Frame-Options", "DENY")
		writer.Header().Set("Referrer-Policy", "no-referrer")
		if !hostAllowed(request.Host, allowed) {
			writeError(writer, &UserError{Message: "request host is not allowed", Status: 403})
			return
		}
		mux.ServeHTTP(writer, request)
	})
}

type updateFunc func(string, uint64, []byte) (Workspace, error)

func updateJSONResource(writer http.ResponseWriter, request *http.Request, _ *Service, update updateFunc) {
	if !mutationAllowed(request) {
		writeError(writer, &UserError{Message: "cross-origin mutations are not allowed", Status: 403})
		return
	}
	expected, err := expectedRevision(request)
	if err != nil {
		writeError(writer, err)
		return
	}
	data, err := readLimited(request.Body, 1<<20)
	if err != nil {
		writeError(writer, &UserError{Message: err.Error(), Status: 413})
		return
	}
	workspace, err := update(request.PathValue("id"), expected, data)
	if err != nil {
		writeError(writer, err)
		return
	}
	writeJSON(writer, http.StatusOK, workspace)
}

func decodeJSONBody(writer http.ResponseWriter, request *http.Request, limit int64, target any) error {
	if !strings.HasPrefix(strings.ToLower(request.Header.Get("Content-Type")), "application/json") {
		return &UserError{Message: "Content-Type must be application/json", Status: 415}
	}
	data, err := readLimited(request.Body, limit)
	if err != nil {
		return &UserError{Message: err.Error(), Status: 413}
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return &UserError{Message: "invalid JSON request body", Status: 400}
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return &UserError{Message: "request body contains trailing JSON", Status: 400}
	}
	return nil
}

func expectedRevision(request *http.Request) (uint64, error) {
	raw := strings.TrimSpace(strings.TrimPrefix(request.Header.Get("If-Match"), "W/"))
	raw = strings.Trim(raw, `"`)
	if raw == "" {
		return 0, &UserError{Message: "If-Match must contain the current workspace revision", Status: 428}
	}
	value, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || value == 0 {
		return 0, &UserError{Message: "If-Match contains an invalid workspace revision", Status: 400}
	}
	return value, nil
}

func mutationAllowed(request *http.Request) bool {
	if site := request.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		return false
	}
	origin := request.Header.Get("Origin")
	if origin == "" {
		return true
	}
	parsed, err := url.Parse(origin)
	return err == nil && strings.EqualFold(parsed.Host, request.Host)
}

func hostAllowed(host string, allowed []string) bool {
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	}
	host = strings.Trim(host, "[]")
	for _, candidate := range allowed {
		if strings.EqualFold(host, strings.Trim(strings.TrimSpace(candidate), "[]")) {
			return true
		}
	}
	return false
}

func queryFromRequest(request *http.Request) (TelemetryQuery, error) {
	limit, _ := strconv.Atoi(request.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(request.URL.Query().Get("offset"))
	return TelemetryQuery{
		Source: request.URL.Query().Get("source"), Severity: request.URL.Query().Get("severity"),
		EvidenceSource: request.URL.Query().Get("evidence_source"), Decision: request.URL.Query().Get("decision"),
		EvidenceStage: request.URL.Query().Get("stage"), Search: request.URL.Query().Get("q"), Limit: limit, Offset: offset,
	}, nil
}

func findBundle(bundles []BundleSummary, id string) (BundleSummary, bool) {
	for _, bundle := range bundles {
		if bundle.ID == id {
			return bundle, true
		}
	}
	return BundleSummary{}, false
}

func zipApprovedBundle(service *Service, workspace WorkspaceView, summary BundleSummary) ([]byte, error) {
	bundleDir := filepath.Join(service.store.root, "bundles", summary.ID)
	files := []string{"plan.json", "config.json", "discovery.json", "activation.json"}
	var output bytes.Buffer
	archive := zip.NewWriter(&output)
	for _, name := range files {
		data, err := os.ReadFile(filepath.Join(bundleDir, name))
		if err != nil {
			archive.Close()
			return nil, err
		}
		header := &zip.FileHeader{Name: "bundle/" + name, Method: zip.Deflate}
		header.SetMode(0o600)
		entry, err := archive.CreateHeader(header)
		if err != nil {
			return nil, err
		}
		if _, err := entry.Write(data); err != nil {
			return nil, err
		}
	}
	header := &zip.FileHeader{Name: "DEPLOYMENT.md", Method: zip.Deflate}
	header.SetMode(0o644)
	entry, _ := archive.CreateHeader(header)
	_, _ = io.WriteString(entry, deploymentInstructions(workspace, summary))
	if err := archive.Close(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

func deploymentInstructions(workspace WorkspaceView, summary BundleSummary) string {
	cfg, _ := config.Parse(workspace.ServiceConfig)
	webhookEnv := ""
	if cfg.Webhook.Enabled && cfg.Webhook.AuthHeaderEnv != "" {
		webhookEnv = cfg.Webhook.AuthHeaderEnv
	}
	requiredEnv := []string{cfg.SessionKeyEnv, cfg.CanaryKeyEnv}
	if webhookEnv != "" {
		requiredEnv = append(requiredEnv, webhookEnv)
	}
	var builder strings.Builder
	builder.WriteString("# Deployment instructions\n\n")
	fmt.Fprintf(&builder, "Application: %q\n\n", workspace.Name)
	fmt.Fprintf(&builder, "Approved bundle: `%s`  \nPlan SHA-256: `%s`  \nReviewed by: %q\n\n", summary.ID, summary.PlanSHA256, summary.ReviewedBy)
	builder.WriteString("The runtime image contains OtterlyDeceptive and this approved bundle only. It does not contain or start the origin application. Start the origin application separately before using passthrough traffic.\n\n")
	if originURL, err := url.Parse(cfg.Origin); err == nil && loopbackHost(originURL.Hostname()) {
		builder.WriteString("> **Docker origin warning:** the configured origin uses a loopback address. A Docker bridge container cannot reach the host through `127.0.0.1` or `localhost`. If the application runs on the host, change **Settings → Operating mode → Genuine origin** to an address such as `http://host.docker.internal:4280`, save, and approve a new bundle before building the image. Decoy routes do not use the origin.\n\n")
	}
	builder.WriteString("Run these commands from the OtterlyDeceptive repository root.\n\n")
	builder.WriteString("## Verify\n\n```bash\nmkdir approved-bundle\nunzip -q ")
	builder.WriteString(summary.ID + ".zip -d approved-bundle\n")
	builder.WriteString("go run ./cmd/otterlydeceptive serve --bundle ./approved-bundle/bundle --check\n```\n\n")
	builder.WriteString("## Build runtime image\n\n```bash\n")
	builder.WriteString("make image BUNDLE_DIR=\"$PWD/approved-bundle/bundle\"\n```\n\n")
	builder.WriteString("If Docker on WSL reports `error getting credentials`, bypass the unavailable credential helper with a temporary Docker config:\n\n```bash\nmkdir -p /tmp/otterly-docker-config\nprintf '{}\\n' > /tmp/otterly-docker-config/config.json\nDOCKER_CONFIG=/tmp/otterly-docker-config make image BUNDLE_DIR=\"$PWD/approved-bundle/bundle\"\n```\n\n")
	builder.WriteString("## Run in Docker\n\n")
	builder.WriteString("Provide these values from your deployment secret store; they are intentionally absent from this archive:\n\n")
	fmt.Fprintf(&builder, "- `%s`: session signing key (at least 32 bytes)\n", cfg.SessionKeyEnv)
	fmt.Fprintf(&builder, "- `%s`: canary signing key (at least 32 bytes and distinct)\n", cfg.CanaryKeyEnv)
	if cfg.Webhook.Enabled && cfg.Webhook.AuthHeaderEnv != "" {
		fmt.Fprintf(&builder, "- `%s`: webhook authentication value\n", cfg.Webhook.AuthHeaderEnv)
	}
	for _, name := range requiredEnv {
		if !safeEnvironmentName(name) {
			builder.WriteString("\nThe configuration contains an invalid environment-variable name. Correct the signing or webhook environment reference before using these commands.\n")
			return builder.String()
		}
	}
	builder.WriteString("\n```bash\n")
	fmt.Fprintf(&builder, "export %s=\"base64:$(openssl rand -base64 32)\"\n", cfg.SessionKeyEnv)
	fmt.Fprintf(&builder, "export %s=\"base64:$(openssl rand -base64 32)\"\n", cfg.CanaryKeyEnv)
	if cfg.Webhook.Enabled && cfg.Webhook.AuthHeaderEnv != "" {
		fmt.Fprintf(&builder, "export %s='<from-secret-store>'\n", cfg.Webhook.AuthHeaderEnv)
	}
	builder.WriteString("docker run --rm --read-only \\\n")
	builder.WriteString("  --add-host=host.docker.internal:host-gateway \\\n")
	proxyPort := listenerPort(cfg.Listen, "8080")
	fmt.Fprintf(&builder, "  -p 127.0.0.1:%s:%s \\\n", proxyPort, proxyPort)
	controlHost, controlPort, controlErr := net.SplitHostPort(cfg.ControlListen)
	if controlErr == nil && publishableListenerHost(controlHost) {
		fmt.Fprintf(&builder, "  -p 127.0.0.1:%s:%s \\\n", controlPort, controlPort)
	}
	builder.WriteString("  -v otterly-telemetry:/var/log/otterly \\\n")
	for _, name := range requiredEnv {
		fmt.Fprintf(&builder, "  --env %s \\\n", name)
	}
	builder.WriteString("  otterly-deceptive:local serve --bundle /bundle\n```\n\n")
	if cfg.Telemetry.DashboardSource != "" {
		fmt.Fprintf(&builder, "Runtime telemetry is configured for dashboard source `%s`. The runtime and management stack share the `otterly-telemetry` Docker volume, so alerts appear in **Security Activity** after starting the management stack with `make management-up`.\n\n", cfg.Telemetry.DashboardSource)
	}
	builder.WriteString("`host.docker.internal` is added for Docker engines that require an explicit host-gateway entry. A control listener bound to `127.0.0.1` remains private inside the container; set `control_listen` to `0.0.0.0:9090` before approval if it must be published. Adjust origins, listener addresses, trusted proxies, and telemetry mounts for the target deployment before serving traffic. The management dashboard is not required at runtime.\n")
	return builder.String()
}

func loopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func listenerPort(address, fallback string) string {
	_, port, err := net.SplitHostPort(address)
	if err != nil || port == "" {
		return fallback
	}
	return port
}

func publishableListenerHost(host string) bool {
	if host == "" || host == "0.0.0.0" || host == "::" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsUnspecified()
}

func writeJSON(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}

func writeError(writer http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	payload := APIError{Error: "internal server error"}
	var user *UserError
	switch {
	case errors.As(err, &user):
		status = user.Status
		payload = APIError{Error: user.Message, Findings: user.Findings}
	case errors.Is(err, ErrNotFound):
		status = http.StatusNotFound
		payload.Error = "resource not found"
	case errors.Is(err, ErrConflict):
		status = http.StatusConflict
		payload.Error = err.Error()
	}
	writeJSON(writer, status, payload)
}

var environmentNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func safeEnvironmentName(value string) bool { return environmentNamePattern.MatchString(value) }
