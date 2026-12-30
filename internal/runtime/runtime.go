package runtime

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/lixiannn/otterly-deceptive/internal/canary"
	"github.com/lixiannn/otterly-deceptive/internal/config"
	"github.com/lixiannn/otterly-deceptive/internal/evidence"
	"github.com/lixiannn/otterly-deceptive/internal/model"
	"github.com/lixiannn/otterly-deceptive/internal/routes"
	"github.com/lixiannn/otterly-deceptive/internal/shadow"
	"github.com/lixiannn/otterly-deceptive/internal/telemetry"
	"github.com/lixiannn/otterly-deceptive/internal/webhook"
)

type Options struct {
	Plan        model.Plan
	Config      config.Service
	Discovery   []byte
	SessionKey  []byte
	CanaryKey   []byte
	WebhookAuth string
	Telemetry   *telemetry.Writer
	Now         func() time.Time
	BlockOrigin bool
}

type linkContextKey struct{}

type routeOperation struct {
	operation model.Operation
	template  routes.Template
}

type discoveryAdvertisement struct {
	method   string
	template routes.Template
}

type Runtime struct {
	cfg            config.Service
	plan           model.Plan
	discovery      []byte
	codec          *canary.Codec
	shadow         *shadow.Runtime
	tracker        *evidence.Tracker
	webhook        *webhook.Dispatcher
	telemetry      *telemetry.Writer
	origin         *httputil.ReverseProxy
	originURL      *url.URL
	operations     []routeOperation
	trusted        []*net.IPNet
	discoveryTpl   routes.Template
	discoveryLinks []discoveryAdvertisement
	now            func() time.Time
	requests       atomic.Int64
	originCalls    atomic.Int64
	shadowCalls    atomic.Int64
	unsupported    atomic.Int64
	telemetryBad   atomic.Bool
	fingerprintKey [32]byte
	blockOrigin    bool
}

func New(options Options) (*Runtime, error) {
	if options.Now == nil {
		options.Now = time.Now
	}
	if err := options.Config.Validate(); err != nil {
		return nil, fmt.Errorf("invalid runtime configuration: %w", err)
	}
	if len(options.Discovery) == 0 {
		return nil, fmt.Errorf("approved discovery document is required")
	}
	if err := validatePlanRoutes(options.Plan, options.Config); err != nil {
		return nil, err
	}
	codec, err := canary.NewWithOptions(
		options.SessionKey,
		options.CanaryKey,
		options.Config.Credentials.RegistryMaxEntries,
		options.Config.Credentials.CanaryTTL.Duration,
	)
	if err != nil {
		return nil, err
	}
	originURL, err := url.Parse(options.Config.Origin)
	if err != nil {
		return nil, fmt.Errorf("parse origin: %w", err)
	}
	r := &Runtime{
		cfg: options.Config, plan: options.Plan, discovery: append([]byte(nil), options.Discovery...), codec: codec,
		shadow:    shadow.New(options.Plan, options.Config.ShadowMaxRecords, options.Config.EvidenceMaxSessions, options.Now),
		tracker:   evidence.New(options.Config.Evidence, options.Config.Alerts.Cooldown.Duration, options.Config.EvidenceMaxSessions, options.Now),
		telemetry: options.Telemetry, originURL: originURL, now: options.Now, blockOrigin: options.BlockOrigin,
	}
	if _, err := rand.Read(r.fingerprintKey[:]); err != nil {
		return nil, fmt.Errorf("initialize fingerprint key: %w", err)
	}
	for _, operation := range options.Plan.Operations {
		template, err := routes.Parse(operation.Path)
		if err != nil {
			return nil, fmt.Errorf("operation %s: %w", operation.ID, err)
		}
		r.operations = append(r.operations, routeOperation{operation: operation, template: template})
	}
	if options.Config.Discovery.Enabled {
		r.discoveryTpl, err = routes.Parse(options.Config.Discovery.Path)
		if err != nil {
			return nil, err
		}
		r.discoveryLinks, err = discoveryResponseLinks(options.Discovery)
		if err != nil {
			return nil, fmt.Errorf("discovery response links: %w", err)
		}
	}
	for _, cidr := range options.Config.TrustedUpstreamProxies {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			return nil, err
		}
		r.trusted = append(r.trusted, network)
	}
	dispatcher, err := webhook.New(options.Config.Webhook, options.Config.Alerts.Cooldown.Duration, options.WebhookAuth, options.Now)
	if err != nil {
		return nil, err
	}
	r.webhook = dispatcher
	r.origin = r.buildOriginProxy()
	return r, nil
}

func (r *Runtime) Handler() http.Handler { return http.HandlerFunc(r.serveHTTP) }

func (r *Runtime) ControlHandler() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		if request.Method != http.MethodGet {
			writer.WriteHeader(http.StatusMethodNotAllowed)
			_ = json.NewEncoder(writer).Encode(map[string]string{"error": "method not allowed"})
			return
		}
		if request.URL.Path == "/healthz" {
			_ = json.NewEncoder(writer).Encode(map[string]string{"status": "ok"})
			return
		}
		if request.URL.Path != "/" {
			writer.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(writer).Encode(map[string]string{"error": "not found"})
			return
		}
		_ = json.NewEncoder(writer).Encode(map[string]any{
			"status": "ok", "mode": r.cfg.Mode,
			"telemetry_degraded": r.telemetryBad.Load(),
			"counts": map[string]int64{
				"requests": r.requests.Load(), "origin": r.originCalls.Load(), "shadow": r.shadowCalls.Load(),
				"unsupported_shadow": r.unsupported.Load(),
			},
			"webhook": r.webhook.Counters(),
		})
	})
}

func (r *Runtime) Close() {
	r.webhook.Stop()
	if r.telemetry != nil {
		r.telemetry.Close()
	}
}

func (r *Runtime) buildOriginProxy() *httputil.ReverseProxy {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	transport.ResponseHeaderTimeout = 30 * time.Second
	transport.IdleConnTimeout = 90 * time.Second
	transport.MaxIdleConns = 100
	proxy := &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(request *httputil.ProxyRequest) {
			request.SetURL(r.originURL)
			if r.cfg.PreserveClientHost {
				request.Out.Host = request.In.Host
			}
			removeForwardingHeaders(request.Out.Header)
			if clientIP := r.effectiveClientIP(request.In); clientIP != "" {
				request.Out.Header.Set("X-Forwarded-For", clientIP)
			}
			if request.In.Host != "" {
				request.Out.Header.Set("X-Forwarded-Host", request.In.Host)
			}
			proto := "http"
			if request.In.TLS != nil {
				proto = "https"
			}
			request.Out.Header.Set("X-Forwarded-Proto", proto)
			if r.shouldAddDiscoveryLink(request.In.Method, request.In.URL.EscapedPath()) {
				request.Out = request.Out.WithContext(context.WithValue(request.Out.Context(), linkContextKey{}, true))
			}
		},
		ModifyResponse: func(response *http.Response) error {
			if response.Request != nil {
				if enabled, _ := response.Request.Context().Value(linkContextKey{}).(bool); enabled {
					r.addDiscoveryLink(response.Header)
				}
			}
			return nil
		},
		ErrorHandler: func(writer http.ResponseWriter, request *http.Request, _ error) {
			r.writeError(writer, http.StatusBadGateway, "bad_gateway", "upstream request failed", nil, request.Method == http.MethodHead)
		},
	}
	return proxy
}

func (r *Runtime) shouldAddDiscoveryLink(method, escapedPath string) bool {
	if r.cfg.Mode != "deceive" || !r.cfg.Discovery.Enabled {
		return false
	}
	for _, advertisement := range r.discoveryLinks {
		if !sameAdvertisementMethod(advertisement.method, method) {
			continue
		}
		if _, ok := routes.Match(advertisement.template, escapedPath); ok {
			return true
		}
	}
	return false
}

func (r *Runtime) addDiscoveryLink(header http.Header) {
	header.Add("Link", fmt.Sprintf("<%s>; rel=\"service-desc\"; type=\"application/openapi+json\"", r.cfg.Discovery.Path))
}

func discoveryResponseLinks(document []byte) ([]discoveryAdvertisement, error) {
	var discoveryDocument struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(document, &discoveryDocument); err != nil {
		return nil, fmt.Errorf("decode OpenAPI paths: %w", err)
	}
	advertisements := make([]discoveryAdvertisement, 0)
	seen := map[string]bool{}
	add := func(method string, template routes.Template) {
		key := method + " " + template.String()
		if seen[key] {
			return
		}
		seen[key] = true
		advertisements = append(advertisements, discoveryAdvertisement{method: method, template: template})
	}
	for path, item := range discoveryDocument.Paths {
		template, err := routes.Parse(path)
		if err != nil {
			return nil, fmt.Errorf("path %q: %w", path, err)
		}
		for rawMethod := range item {
			method := strings.ToUpper(rawMethod)
			switch method {
			case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
			default:
				continue
			}
			add(method, template)
			if alias, ok := indexAlias(path); ok && (method == http.MethodGet || method == http.MethodHead) {
				aliasTemplate, parseErr := routes.Parse(alias)
				if parseErr != nil {
					return nil, parseErr
				}
				add(method, aliasTemplate)
			}
		}
	}
	return advertisements, nil
}

func sameAdvertisementMethod(left, right string) bool {
	left, right = strings.ToUpper(left), strings.ToUpper(right)
	if left == right {
		return true
	}
	return (left == http.MethodGet || left == http.MethodHead) && (right == http.MethodGet || right == http.MethodHead)
}

func indexAlias(path string) (string, bool) {
	base := strings.TrimSuffix(path, "/")
	if base != "/index.php" && !strings.HasSuffix(base, "/index.php") {
		return "", false
	}
	alias := strings.TrimSuffix(base, "index.php")
	if alias == "" {
		alias = "/"
	}
	return alias, true
}

func (r *Runtime) serveHTTP(writer http.ResponseWriter, request *http.Request) {
	r.requests.Add(1)
	now := r.now()
	requestID := randomID()
	operation, params, decoy, operationTemplate := r.matchOperation(request.Method, request.URL.EscapedPath())
	if r.cfg.Mode == "deceive" && r.cfg.Discovery.Enabled && (request.Method == http.MethodGet || request.Method == http.MethodHead) {
		if _, ok := routes.Match(r.discoveryTpl, request.URL.EscapedPath()); ok && (operation == nil || !routes.MoreSpecific(operationTemplate, r.discoveryTpl)) {
			r.audit(map[string]any{"event": "audit", "timestamp": now.UTC().Format(time.RFC3339Nano), "request_id": requestID, "method": request.Method, "route": r.cfg.Discovery.Path, "decision": "discovery", "mode": r.cfg.Mode})
			writer.Header().Set("Content-Type", "application/openapi+json;version=3.0")
			writer.Header().Set("X-Content-Type-Options", "nosniff")
			writer.WriteHeader(http.StatusOK)
			if request.Method != http.MethodHead {
				_, _ = writer.Write(r.discovery)
			}
			return
		}
	}
	inspection := bodyInspection{}
	scanComplete := true
	if r.cfg.RequestInspection.InspectCredentials() {
		inspection = r.inspectBody(request, r.cfg.InspectionLimit)
		scanComplete = inspection.Complete
	}
	canaries := r.scanCanaries(request, inspection.Decoded, now)
	fingerprint := r.fingerprint(request, inspection.Fingerprint)
	clientIP := r.effectiveClientIP(request)
	safeToSetCookie := safeCookieContext(request)

	sessionID := ""
	verifiedSession := false
	if r.cfg.SessionCookiesEnabled() {
		for _, cookie := range request.Cookies() {
			if cookie.Name != r.cfg.SessionCookie {
				continue
			}
			if claims, verifyErr := r.codec.VerifySession(cookie.Value, now); verifyErr == nil {
				sessionID = claims.Session
				verifiedSession = true
				break
			}
		}
	}
	containedSession := ""
	containedAbsolute := int64(0)
	if r.cfg.Containment.Persistent && r.cfg.ContainmentCookieEnabled {
		for _, cookie := range request.Cookies() {
			if cookie.Name != r.cfg.ContainmentCookie {
				continue
			}
			if claims, verifyErr := r.codec.VerifyContainment(cookie.Value, now); verifyErr == nil {
				containedSession, containedAbsolute = claims.Session, claims.Absolute
				sessionID = claims.Session
				verifiedSession = true
				break
			}
		}
	}
	hadVerifiedSession := verifiedSession
	hypothetical := r.cfg.Mode == "observe"

	canarySession, canaryID := "", ""
	sessionFromCanary := false
	if len(canaries) > 0 {
		canarySession, canaryID = canaries[0].Session, canaries[0].Canary
		if sessionID == "" && canarySession != "" {
			sessionID = canarySession
			verifiedSession = true
			sessionFromCanary = true
		}
	}
	lureCredential := containsLureCredential(canaries)
	confirmed := !hypothetical && lureCredential && (operation == nil || operation.Kind != "decoy")
	interaction := !hypothetical && (confirmed || lureCredential || (decoy && operation != nil && operationIsMeaningful(*operation, hadVerifiedSession, request.URL.Query())))
	willIssueSession := false
	shadowSessionID := sessionID
	if shadowSessionID == "" {
		shadowSessionID = randomID()
	}
	if r.cfg.Mode == "deceive" && r.cfg.SessionCookiesEnabled() && safeToSetCookie && (decoy || len(canaries) > 0) && (sessionID == "" || sessionFromCanary) {
		if sessionID == "" {
			sessionID = shadowSessionID
		}
		verifiedSession = true
		willIssueSession = true
	}
	evidenceSession := ""
	if verifiedSession || willIssueSession {
		evidenceSession = sessionID
	}

	decision := "origin"
	if hypothetical {
		if decoy {
			decision = "would_shadow_decoy"
		}
		if len(canaries) > 0 {
			decision = "would_shadow_canary"
		}
	} else if decoy || containedSession != "" || len(canaries) > 0 {
		decision = "shadow"
	}

	if decoy || len(canaries) > 0 || (decision == "shadow" && containedSession != "") {
		resourceID := ""
		operationID := "unmatched"
		decoyID := ""
		if operation != nil {
			operationID, resourceID = operation.ID, operation.Resource
			if operation.Kind == "decoy" {
				decoyID = operation.ID
			}
		}
		r.record(evidence.Observation{
			Time: now, RequestID: requestID, SessionID: evidenceSession, CanarySessionID: canarySession,
			CanaryID: canaryID, CanaryIDs: canaryIDs(canaries), CredentialPurpose: primaryCanaryPurpose(canaries),
			CredentialSource: primaryCanarySource(canaries), ClientIP: clientIP, OperationID: operationID, DecoyID: decoyID,
			ResourceID: resourceID, Fingerprint: fingerprint, Hypothetical: hypothetical, Interaction: interaction, Confirmed: confirmed,
		})
	}
	stage := evidenceStage(decoy, interaction, confirmed)

	if decision == "origin" {
		if r.blockOrigin {
			r.writeError(writer, http.StatusServiceUnavailable, "origin_blocked", "origin access is disabled in preview", nil, request.Method == http.MethodHead)
			return
		}
		r.auditObservation(requestID, now, request.Method, operation, "origin", evidenceSession, canarySession, canaries, stage, scanComplete, hypothetical)
		r.originCalls.Add(1)
		r.origin.ServeHTTP(writer, r.originRequest(request, now))
		return
	}
	if hypothetical {
		if r.blockOrigin {
			r.writeError(writer, http.StatusServiceUnavailable, "origin_blocked", "origin access is disabled in preview", nil, request.Method == http.MethodHead)
			return
		}
		r.auditObservation(requestID, now, request.Method, operation, decision, evidenceSession, canarySession, canaries, stage, scanComplete, true)
		r.originCalls.Add(1)
		r.origin.ServeHTTP(writer, r.originRequest(request, now))
		return
	}

	if operation == nil {
		r.unsupported.Add(1)
		r.auditObservation(requestID, now, request.Method, nil, "shadow_rejected", evidenceSession, canarySession, canaries, stage, scanComplete, false)
		issueContainment := len(canaries) > 0 && r.cfg.Containment.Persistent && r.cfg.ContainmentCookieEnabled && safeToSetCookie
		cookies := r.cookies(sessionID, willIssueSession, issueContainment, containedAbsolute, containedSession != "" || issueContainment, safeToSetCookie, now)
		r.writeError(writer, http.StatusNotFound, "not_found", "resource not found", cookies, request.Method == http.MethodHead)
		return
	}
	if r.shouldAddDiscoveryLink(request.Method, request.URL.EscapedPath()) {
		r.addDiscoveryLink(writer.Header())
	}

	shadowBody := inspection.Decoded
	bodyComplete := inspection.Captured && inspection.Complete
	if !inspection.Captured {
		var status int
		shadowBody, bodyComplete, status = r.captureShadowBody(request, r.cfg.InspectionLimit)
		if !bodyComplete {
			r.auditShadowFailure(requestID, now, "shadow_request_rejected", "request body could not be validated")
			code := "invalid_request"
			switch status {
			case http.StatusRequestEntityTooLarge:
				code = "request_too_large"
			case http.StatusUnsupportedMediaType:
				code = "unsupported_media_type"
			}
			r.writeError(writer, status, code, "request body cannot be processed", nil, request.Method == http.MethodHead)
			return
		}
	} else if !bodyComplete {
		r.auditShadowFailure(requestID, now, "shadow_request_rejected", "incomplete request body")
		r.writeError(writer, http.StatusRequestEntityTooLarge, "request_too_large", "request body cannot be processed", nil, request.Method == http.MethodHead)
		return
	}
	identity := r.syntheticIdentity(request, *operation, now)
	prepared, prepareFailure := r.shadow.PrepareRequest(*operation, params, request.URL.Query(), shadowBody, bodyComplete, identity)
	if prepareFailure != nil {
		r.auditShadowFailure(requestID, now, "shadow_request_rejected", prepareFailure.Internal)
		r.writeShadowResponse(writer, *prepareFailure, request.Method == http.MethodHead, nil)
		return
	}
	prepared.SessionID = shadowSessionID
	prepared.IssueCredential = func() (string, error) {
		scheme := operation.CredentialScheme
		if scheme == "" {
			scheme = r.defaultCredentialScheme()
		}
		purpose := operation.CredentialPurpose
		if purpose == "" {
			purpose = "lure"
		}
		token, _, err := r.codec.MintCredentialWithMetadata(shadowSessionID, randomID(), scheme, purpose, operation.ID, now)
		return token, err
	}
	shadowResponse := r.shadow.Handle(prepared)
	r.shadowCalls.Add(1)
	if shadowResponse.Internal != "" {
		r.auditShadowFailure(requestID, now, "shadow_error", shadowResponse.Internal)
	}
	issueContainment := len(canaries) > 0 && r.cfg.Containment.Persistent && r.cfg.ContainmentCookieEnabled && safeToSetCookie
	r.auditObservation(requestID, now, request.Method, operation, decision, evidenceSession, canarySession, canaries, stage, scanComplete, false)
	cookies := r.cookies(sessionID, willIssueSession, issueContainment, containedAbsolute, containedSession != "" || issueContainment, safeToSetCookie, now)
	r.writeShadowResponse(writer, shadowResponse, request.Method == http.MethodHead, cookies)
}

func (r *Runtime) cookies(sessionID string, issueSession, issueContainment bool, absolute int64, refreshContainment, safe bool, now time.Time) []*http.Cookie {
	if !safe || sessionID == "" {
		return nil
	}
	cookies := []*http.Cookie{}
	if issueSession && r.cfg.SessionCookiesEnabled() {
		value, _, err := r.codec.MintSession(sessionID, now, r.cfg.SessionTTL.Duration)
		if err == nil {
			cookies = append(cookies, &http.Cookie{Name: r.cfg.SessionCookie, Value: value, Path: "/", HttpOnly: true, Secure: r.cfg.CookieSecure, SameSite: http.SameSiteLaxMode, MaxAge: int(r.cfg.SessionTTL.Duration.Seconds())})
		}
	}
	if !r.cfg.ContainmentCookieEnabled || !r.cfg.Containment.Persistent {
		return cookies
	}
	absoluteTTL := r.cfg.Containment.AbsoluteTTL.Duration
	if absolute > 0 {
		absoluteTTL = time.Unix(absolute, 0).Sub(now)
	}
	if absoluteTTL <= 0 {
		return cookies
	}
	if issueContainment {
		value, claims, err := r.codec.MintContainment(sessionID, now, r.cfg.Containment.TTL.Duration, absoluteTTL)
		if err == nil {
			maxAge := time.Unix(claims.Expires, 0).Sub(now)
			if absoluteTTL < maxAge {
				maxAge = absoluteTTL
			}
			cookies = append(cookies, &http.Cookie{Name: r.cfg.ContainmentCookie, Value: value, Path: "/", HttpOnly: true, Secure: r.cfg.CookieSecure, SameSite: http.SameSiteLaxMode, MaxAge: int(maxAge.Seconds())})
		}
	} else if refreshContainment {
		value, _, err := r.codec.MintContainment(sessionID, now, r.cfg.Containment.TTL.Duration, absoluteTTL)
		if err == nil {
			maxAge := r.cfg.Containment.TTL.Duration
			if absoluteTTL < maxAge {
				maxAge = absoluteTTL
			}
			cookies = append(cookies, &http.Cookie{Name: r.cfg.ContainmentCookie, Value: value, Path: "/", HttpOnly: true, Secure: r.cfg.CookieSecure, SameSite: http.SameSiteLaxMode, MaxAge: int(maxAge.Seconds())})
		}
	}
	return cookies
}

func (r *Runtime) matchOperation(method, path string) (*model.Operation, map[string]string, bool, routes.Template) {
	method = strings.ToUpper(method)
	var matched *model.Operation
	var matchedParams map[string]string
	var matchedTemplate routes.Template
	decoy := false
	selectMatch := func(candidate *routeOperation, params map[string]string) bool {
		if matched == nil || routes.MoreSpecific(candidate.template, matchedTemplate) {
			operation := candidate.operation
			matched = &operation
			matchedParams = params
			matchedTemplate = candidate.template
			decoy = operation.Kind == "decoy"
			return true
		}
		if routes.MoreSpecific(matchedTemplate, candidate.template) {
			return true
		}
		return false
	}
	for index := range r.operations {
		candidate := &r.operations[index]
		if !strings.EqualFold(candidate.operation.Method, method) {
			continue
		}
		params, ok := routes.Match(candidate.template, path)
		if !ok {
			continue
		}
		if !selectMatch(candidate, params) {
			return nil, nil, false, nil
		}
	}
	if matched == nil && method == http.MethodHead {
		for index := range r.operations {
			candidate := &r.operations[index]
			if !strings.EqualFold(candidate.operation.Method, http.MethodGet) {
				continue
			}
			params, ok := routes.Match(candidate.template, path)
			if !ok {
				continue
			}
			if !selectMatch(candidate, params) {
				return nil, nil, false, nil
			}
		}
	}
	return matched, matchedParams, decoy, matchedTemplate
}

type bodyInspection struct {
	Captured    bool
	Complete    bool
	Raw         []byte
	Decoded     []byte
	Fingerprint []byte
}

func (r *Runtime) inspectBody(request *http.Request, limit int64) bodyInspection {
	if request.Body == nil || request.Body == http.NoBody {
		request.Body = http.NoBody
		return bodyInspection{Captured: true, Complete: true}
	}
	encoding := strings.ToLower(strings.TrimSpace(request.Header.Get("Content-Encoding")))
	rawLimit := limit
	if encoding == "gzip" {
		rawLimit += 2048
	}
	if request.ContentLength < 0 || request.ContentLength > rawLimit || len(request.TransferEncoding) > 0 || request.Header.Get("Expect") != "" {
		return bodyInspection{}
	}
	if encoding != "" && encoding != "identity" && encoding != "gzip" {
		return bodyInspection{}
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, rawLimit+1))
	if err != nil {
		request.Body = &combinedBody{Reader: io.MultiReader(bytes.NewReader(raw), request.Body), closer: request.Body}
		return bodyInspection{Captured: true, Complete: false, Raw: raw, Fingerprint: raw}
	}
	rawComplete := int64(len(raw)) <= rawLimit
	if rawComplete {
		_ = request.Body.Close()
		request.Body = io.NopCloser(bytes.NewReader(raw))
	} else {
		request.Body = &combinedBody{Reader: io.MultiReader(bytes.NewReader(raw), request.Body), closer: request.Body}
	}
	inspection := bodyInspection{Captured: true, Complete: rawComplete, Raw: raw, Fingerprint: raw}
	if encoding == "" || encoding == "identity" {
		if int64(len(raw)) > limit {
			inspection.Complete = false
			inspection.Raw = raw[:limit]
			inspection.Fingerprint = raw[:limit]
			inspection.Decoded = raw[:limit]
			return inspection
		}
		inspection.Decoded = raw
		return inspection
	}
	if !rawComplete {
		return inspection
	}
	decoded, decodedComplete := r.decodedForScan(raw, limit)
	inspection.Decoded = decoded
	inspection.Complete = decodedComplete
	return inspection
}

func (r *Runtime) decodedForScan(data []byte, limit int64) ([]byte, bool) {
	reader, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, false
	}
	defer reader.Close()
	decoded, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if int64(len(decoded)) > limit {
		return decoded[:limit], false
	}
	if err != nil && err != io.EOF {
		return decoded, false
	}
	return decoded, true
}

func (r *Runtime) captureShadowBody(request *http.Request, limit int64) ([]byte, bool, int) {
	if request.Body == nil || request.Body == http.NoBody {
		return nil, true, http.StatusOK
	}
	encoding := strings.ToLower(strings.TrimSpace(request.Header.Get("Content-Encoding")))
	if encoding != "" && encoding != "identity" && encoding != "gzip" {
		return nil, false, http.StatusUnsupportedMediaType
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, limit+1))
	_ = request.Body.Close()
	if err != nil || int64(len(raw)) > limit {
		return nil, false, http.StatusRequestEntityTooLarge
	}
	if encoding == "gzip" {
		decoded, complete := r.decodedForScan(raw, limit)
		if !complete {
			return nil, false, http.StatusRequestEntityTooLarge
		}
		return decoded, true, http.StatusOK
	}
	return raw, true, http.StatusOK
}

func (r *Runtime) scanCanaries(request *http.Request, body []byte, now time.Time) []canary.CanaryClaims {
	data := append([]byte(nil), body...)
	data = append(data, '\n')
	for name, values := range request.Header {
		data = append(data, name...)
		data = append(data, ':')
		for _, value := range values {
			data = append(data, value...)
			data = append(data, '\n')
		}
	}
	data = append(data, request.URL.RawQuery...)
	data = append(data, '\n')
	if decoded, err := url.QueryUnescape(request.URL.RawQuery); err == nil {
		data = append(data, decoded...)
		data = append(data, '\n')
	}
	data = append(data, request.URL.EscapedPath()...)
	return r.codec.FindCanariesAt(data, now)
}

func (r *Runtime) fingerprint(request *http.Request, body []byte) string {
	mac := hmac.New(sha256.New, r.fingerprintKey[:])
	_, _ = mac.Write([]byte(request.Method + "\n" + request.URL.EscapedPath() + "\n" + request.URL.RawQuery + "\n"))
	_, _ = mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func (r *Runtime) record(observation evidence.Observation) {
	result := r.tracker.Record(observation)
	if result.Alert == nil {
		return
	}
	alert := *result.Alert
	if !r.cfg.Webhook.IncludeClientAddress {
		alert.ClientAddress = ""
	}
	if r.telemetry != nil {
		if err := r.telemetry.Alert(alert); err != nil {
			r.telemetryBad.Store(true)
		}
	}
	if r.cfg.Webhook.IncludeClientAddress {
		result.Alert.ClientAddress = observation.ClientIP
	}
	r.webhook.Enqueue(*result.Alert)
}

func (r *Runtime) auditObservation(requestID string, now time.Time, method string, operation *model.Operation, decision, sessionID, canarySession string, canaries []canary.CanaryClaims, stage string, scanComplete, hypothetical bool) {
	route := "<unmatched>"
	operationID, decoyID, operationKind := "", "", ""
	if operation != nil {
		route, operationID = operation.Path, operation.ID
		operationKind = operation.Kind
		if operation.Kind == "decoy" {
			decoyID = operation.ID
		}
	}
	canaryID := ""
	if len(canaries) > 0 {
		canaryID = canaries[0].Canary
	}
	event := map[string]any{
		"event": "audit", "timestamp": now.UTC().Format(time.RFC3339Nano), "request_id": requestID,
		"method": method, "route": route, "operation_id": operationID, "decoy_id": decoyID,
		"operation_kind": operationKind,
		"decision":       decision, "mode": r.cfg.Mode, "session_id": sessionID,
		"canary_linked_session": canarySession, "canary_id": canaryID, "canary_ids": canaryIDs(canaries),
		"credential_purpose": primaryCanaryPurpose(canaries), "credential_source": primaryCanarySource(canaries),
		"evidence_stage": stage, "decoy_exposed": stage == "exposure" || stage == "interaction" || stage == "confirmed",
		"meaningful_interaction": stage == "interaction" || stage == "confirmed",
		"confirmed_deception":    stage == "confirmed",
		"scan_complete":          scanComplete, "hypothetical": hypothetical,
	}
	r.audit(event)
}

func canaryIDs(canaries []canary.CanaryClaims) []string {
	out := make([]string, 0, len(canaries))
	for _, claim := range canaries {
		out = append(out, claim.Canary)
	}
	return out
}

func containsLureCredential(canaries []canary.CanaryClaims) bool {
	for _, claim := range canaries {
		if claim.Purpose == "" || claim.Purpose == "lure" {
			return true
		}
	}
	return false
}

func primaryCanaryPurpose(canaries []canary.CanaryClaims) string {
	if len(canaries) == 0 {
		return ""
	}
	return canaries[0].Purpose
}

func primaryCanarySource(canaries []canary.CanaryClaims) string {
	if len(canaries) == 0 {
		return ""
	}
	return canaries[0].SourceID
}

func operationIsMeaningful(operation model.Operation, hadSession bool, query url.Values) bool {
	if hadSession {
		return true
	}
	switch operation.Action {
	case "create", "update", "delete", "action":
		return true
	case "list":
		return len(query) > 0
	case "get":
		return operation.Resource != "" && query.Get("refresh") != ""
	default:
		return false
	}
}

func evidenceStage(decoy, interaction, confirmed bool) string {
	if confirmed {
		return "confirmed"
	}
	if interaction {
		return "interaction"
	}
	if decoy {
		return "exposure"
	}
	return ""
}

func (r *Runtime) audit(event any) {
	if r.telemetry == nil {
		return
	}
	if err := r.telemetry.Audit(event); err != nil {
		r.telemetryBad.Store(true)
	}
}

func (r *Runtime) effectiveClientIP(request *http.Request) string {
	host, _, err := net.SplitHostPort(request.RemoteAddr)
	if err != nil {
		host = request.RemoteAddr
	}
	peer := net.ParseIP(host)
	if peer == nil {
		return ""
	}
	if !r.isTrusted(peer) {
		return peer.String()
	}
	values := request.Header.Values("X-Forwarded-For")
	addresses := []net.IP{peer}
	for _, value := range values {
		for _, part := range strings.Split(value, ",") {
			if parsed := net.ParseIP(strings.TrimSpace(part)); parsed != nil {
				addresses = append(addresses, parsed)
			}
		}
	}
	for index := len(addresses) - 1; index >= 0; index-- {
		if !r.isTrusted(addresses[index]) {
			return addresses[index].String()
		}
	}
	return peer.String()
}

func (r *Runtime) isTrusted(ip net.IP) bool {
	for _, network := range r.trusted {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

func safeCookieContext(request *http.Request) bool {
	switch strings.ToLower(request.Header.Get("Sec-Fetch-Site")) {
	case "", "same-origin", "none":
		return true
	default:
		return false
	}
}

func (r *Runtime) canaryValueFor(operation *model.Operation, sessionID string, now time.Time) string {
	if operation.CredentialField == "" || sessionID == "" {
		return ""
	}
	token, _, err := r.codec.MintCredential(sessionID, randomID(), operation.CredentialScheme, now)
	if err != nil {
		return ""
	}
	return token
}

func (r *Runtime) originRequest(request *http.Request, now time.Time) *http.Request {
	clone := request.Clone(request.Context())
	clone.Header = request.Header.Clone()
	if r.cfg.Mode == "deceive" {
		r.removeInternalCookies(clone, now)
	}
	removeForwardingHeaders(clone.Header)
	return clone
}

func removeForwardingHeaders(header http.Header) {
	header.Del("Forwarded")
	for name := range header {
		if strings.HasPrefix(strings.ToLower(name), "x-forwarded-") {
			header.Del(name)
		}
	}
}

func (r *Runtime) removeInternalCookies(request *http.Request, now time.Time) {
	if !r.cfg.SessionCookiesEnabled() && !r.cfg.ContainmentCookieEnabled {
		return
	}
	kept := []string{}
	for _, header := range request.Header.Values("Cookie") {
		for _, part := range strings.Split(header, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			name, value := part, ""
			if index := strings.IndexByte(part, '='); index >= 0 {
				name = strings.TrimSpace(part[:index])
				value = strings.TrimSpace(part[index+1:])
			}
			if r.validInternalCookie(name, value, now) {
				continue
			}
			kept = append(kept, part)
		}
	}
	request.Header.Del("Cookie")
	if len(kept) > 0 {
		request.Header.Set("Cookie", strings.Join(kept, "; "))
	}
}

func (r *Runtime) validInternalCookie(name, value string, now time.Time) bool {
	if r.cfg.SessionCookiesEnabled() && name == r.cfg.SessionCookie {
		if _, err := r.codec.VerifySession(value, now); err == nil {
			return true
		}
	}
	if r.cfg.ContainmentCookieEnabled && r.cfg.Containment.Persistent && name == r.cfg.ContainmentCookie {
		if _, err := r.codec.VerifyContainment(value, now); err == nil {
			return true
		}
	}
	return false
}

func (r *Runtime) syntheticIdentity(request *http.Request, operation model.Operation, now time.Time) shadow.Identity {
	if !r.cfg.SyntheticAuth.Enabled {
		return shadow.Identity{}
	}
	names := make([]string, 0, len(r.cfg.SyntheticAuth.Schemes))
	for name := range r.cfg.SyntheticAuth.Schemes {
		names = append(names, name)
	}
	sort.Strings(names)
	presented := false
	var fallback *shadow.Identity
	for _, name := range names {
		scheme := r.cfg.SyntheticAuth.Schemes[name]
		token, ok := extractSyntheticCredential(request, scheme)
		if !ok {
			continue
		}
		presented = true
		if token == "" {
			continue
		}
		credential, err := r.codec.VerifyCredential(token, now)
		if err != nil {
			continue
		}
		if credential.Scheme != "" && credential.Scheme != name {
			continue
		}
		identityScheme := credential.Scheme
		if identityScheme == "" {
			identityScheme = name
		}
		candidate := shadow.Identity{Presented: true, Authenticated: true, Scheme: identityScheme, Session: credential.Session, CredentialID: credential.ID}
		if len(operation.Security) == 0 || containsString(operation.Security, identityScheme) {
			return candidate
		}
		if fallback == nil {
			value := candidate
			fallback = &value
		}
	}
	if fallback != nil {
		return *fallback
	}
	return shadow.Identity{Presented: presented}
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func extractSyntheticCredential(request *http.Request, scheme config.SyntheticAuthScheme) (string, bool) {
	switch scheme.Type {
	case "bearer":
		value := request.Header.Get(scheme.Name)
		if value == "" {
			return "", false
		}
		prefix := scheme.Prefix
		if prefix == "" {
			prefix = "Bearer "
		}
		if !strings.HasPrefix(strings.ToLower(value), strings.ToLower(prefix)) {
			return "", true
		}
		return strings.TrimSpace(value[len(prefix):]), true
	case "api_key":
		value := ""
		switch scheme.In {
		case "header":
			value = request.Header.Get(scheme.Name)
		case "query":
			value = request.URL.Query().Get(scheme.Name)
		case "cookie":
			if cookie, err := request.Cookie(scheme.Name); err == nil {
				value = cookie.Value
			}
		}
		if value == "" {
			return "", false
		}
		if scheme.Prefix != "" && !strings.HasPrefix(value, scheme.Prefix) {
			return "", true
		}
		return strings.TrimSpace(strings.TrimPrefix(value, scheme.Prefix)), true
	default:
		return "", false
	}
}

func (r *Runtime) defaultCredentialScheme() string {
	names := make([]string, 0, len(r.cfg.SyntheticAuth.Schemes))
	for name := range r.cfg.SyntheticAuth.Schemes {
		names = append(names, name)
	}
	if len(names) == 0 {
		return ""
	}
	sort.Strings(names)
	return names[0]
}

func (r *Runtime) auditShadowFailure(requestID string, now time.Time, decision, reason string) {
	r.audit(map[string]any{
		"event": "audit", "timestamp": now.UTC().Format(time.RFC3339Nano), "request_id": requestID,
		"decision": decision, "mode": r.cfg.Mode, "internal_reason": reason,
	})
}

func (r *Runtime) writeShadowResponse(writer http.ResponseWriter, response shadow.Response, head bool, cookies []*http.Cookie) {
	r.writeResponse(writer, response.Status, response.Body, response.Raw, response.ContentType, response.Headers, cookies, head)
}

func (r *Runtime) writeError(writer http.ResponseWriter, status int, code, message string, cookies []*http.Cookie, head bool) {
	response := shadow.ErrorResponse(r.plan.Application, status, code, message, "")
	r.writeResponse(writer, status, response.Body, response.Raw, response.ContentType, response.Headers, cookies, head)
}

func (r *Runtime) writeResponse(writer http.ResponseWriter, status int, body any, raw []byte, contentType string, headers map[string]string, cookies []*http.Cookie, head bool) {
	for _, cookie := range cookies {
		http.SetCookie(writer, cookie)
	}
	for name, value := range headers {
		if strings.EqualFold(name, "Link") {
			writer.Header().Add(name, value)
		} else {
			writer.Header().Set(name, value)
		}
	}
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	if status == http.StatusNoContent {
		writer.WriteHeader(status)
		return
	}
	if contentType == "" {
		contentType = "application/json"
	}
	writer.Header().Set("Content-Type", contentType)
	writer.WriteHeader(status)
	if head {
		return
	}
	if raw != nil {
		_, _ = writer.Write(raw)
		return
	}
	_ = json.NewEncoder(writer).Encode(body)
}

func randomID() string {
	data := make([]byte, 16)
	if _, err := rand.Read(data); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return hex.EncodeToString(data)
}

type combinedBody struct {
	io.Reader
	closer io.Closer
}

func (b *combinedBody) Close() error { return b.closer.Close() }

func validatePlanRoutes(plan model.Plan, cfg config.Service) error {
	seenIDs := map[string]bool{}
	type candidate struct {
		operation model.Operation
		template  routes.Template
	}
	candidates := make([]candidate, 0, len(plan.Operations))
	for _, operation := range plan.Operations {
		if operation.ID == "" || seenIDs[operation.ID] {
			return fmt.Errorf("plan has an empty or duplicate operation ID %q", operation.ID)
		}
		seenIDs[operation.ID] = true
		template, err := routes.Parse(operation.Path)
		if err != nil {
			return fmt.Errorf("operation %s: %w", operation.ID, err)
		}
		operation.Method = strings.ToUpper(operation.Method)
		if operation.Kind != "decoy" && operation.Kind != "genuine_shadow" {
			return fmt.Errorf("operation %s has unsupported kind %q", operation.ID, operation.Kind)
		}
		candidates = append(candidates, candidate{operation: operation, template: template})
	}
	for leftIndex, left := range candidates {
		if left.operation.Kind != "decoy" {
			continue
		}
		for rightIndex, right := range candidates {
			if leftIndex == rightIndex {
				continue
			}
			if routes.MethodsOverlap(left.operation.Method, right.operation.Method) && routes.Ambiguous(left.template, right.template) {
				return fmt.Errorf("decoy %s overlaps operation %s", left.operation.ID, right.operation.ID)
			}
		}
	}
	if cfg.Discovery.Enabled {
		discoveryTemplate, err := routes.Parse(cfg.Discovery.Path)
		if err != nil {
			return fmt.Errorf("discovery path: %w", err)
		}
		for _, operation := range candidates {
			if routes.MethodsOverlap("GET", operation.operation.Method) && routes.Ambiguous(discoveryTemplate, operation.template) {
				return fmt.Errorf("discovery route overlaps operation %s", operation.operation.ID)
			}
		}
	}
	return nil
}

func findPreviewOperation(plan model.Plan, id string) (model.Operation, bool) {
	for _, operation := range plan.Operations {
		if operation.ID == id {
			return operation, true
		}
	}
	return model.Operation{}, false
}

func previewSibling(plan model.Plan, resource, action string) (model.Operation, bool) {
	if resource == "" {
		return model.Operation{}, false
	}
	for _, operation := range plan.Operations {
		if operation.Kind == "decoy" && operation.Resource == resource && operation.Action == action {
			return operation, true
		}
	}
	return model.Operation{}, false
}

func previewSampleID(operation model.Operation, resources map[string]model.Resource) string {
	if resource, ok := resources[operation.Resource]; ok && len(resource.Fixtures) > 0 {
		var fixture map[string]any
		if json.Unmarshal(resource.Fixtures[0], &fixture) == nil {
			if id := fmt.Sprint(fixture["id"]); id != "" && id != "<nil>" {
				return id
			}
		}
	}
	for _, parameter := range operation.Parameters {
		if parameter.In == "path" {
			return previewSampleValue(parameter.Schema, "preview_1")
		}
	}
	return "preview_1"
}

func previewPathParameterNames(path string) []string {
	names := make([]string, 0)
	for _, segment := range strings.Split(strings.Trim(path, "/"), "/") {
		if len(segment) >= 3 && segment[0] == '{' && segment[len(segment)-1] == '}' {
			names = append(names, segment[1:len(segment)-1])
		}
	}
	return names
}

func previewPathParameterSchema(operation model.Operation, name string) json.RawMessage {
	for _, parameter := range operation.Parameters {
		if parameter.In == "path" && parameter.Name == name {
			return parameter.Schema
		}
	}
	return nil
}

func requiresPathParameter(action string) bool {
	switch action {
	case "get", "update", "action", "delete":
		return true
	default:
		return false
	}
}

func previewBody(plan model.Plan, operation model.Operation, resources map[string]model.Resource) any {
	if resource, ok := resources[operation.Resource]; ok && len(resource.Fixtures) > 0 {
		var fixture map[string]any
		if json.Unmarshal(resource.Fixtures[0], &fixture) == nil {
			delete(fixture, "id")
			delete(fixture, "created_at")
			delete(fixture, "updated_at")
			return fixture
		}
	}
	raw := operation.RequestSchema
	if len(raw) == 0 && operation.Resource != "" {
		if resource, ok := resources[operation.Resource]; ok {
			raw = resource.Schema
		}
	}
	var schema map[string]any
	if len(raw) > 0 && json.Unmarshal(raw, &schema) == nil {
		if object, ok := previewSchemaValue(schema, 0).(map[string]any); ok {
			delete(object, "id")
			return object
		}
	}
	return map[string]any{}
}

func previewSchemaValue(schema map[string]any, depth int) any {
	if depth > 5 {
		return nil
	}
	if value, ok := schema["default"]; ok {
		return value
	}
	if values, ok := schema["enum"].([]any); ok && len(values) > 0 {
		return values[0]
	}
	if properties, ok := schema["properties"].(map[string]any); ok {
		object := map[string]any{}
		for name, raw := range properties {
			if child, ok := raw.(map[string]any); ok {
				object[name] = previewSchemaValue(child, depth+1)
			}
		}
		return object
	}
	if items, ok := schema["items"].(map[string]any); ok {
		return []any{previewSchemaValue(items, depth+1)}
	}
	switch schema["type"] {
	case "boolean":
		return true
	case "integer", "number":
		return 1
	case "array":
		return []any{}
	case "object":
		return map[string]any{}
	default:
		return previewSampleText(fmt.Sprint(schema["format"]), fmt.Sprint(schema["pattern"]))
	}
}

func previewSampleValue(raw json.RawMessage, fallback string) string {
	var schema map[string]any
	if len(raw) > 0 && json.Unmarshal(raw, &schema) == nil {
		if value, ok := previewSchemaValue(schema, 0).(string); ok && value != "" {
			return value
		}
	}
	return fallback
}

func previewSampleText(format, pattern string) string {
	if format == "uuid" {
		return "00000000-0000-4000-8000-000000000001"
	}
	if format == "date-time" {
		return "2026-01-01T00:00:00Z"
	}
	if format == "date" {
		return "2026-01-01"
	}
	if strings.Contains(pattern, "mail") {
		return "preview@example.test"
	}
	return "preview-value"
}

func previewResponseID(body any) string {
	if object, ok := body.(map[string]any); ok {
		if id := fmt.Sprint(object["id"]); id != "" && id != "<nil>" {
			return id
		}
	}
	return ""
}

func previewFirstItemID(plan model.Plan, body any) string {
	object, ok := body.(map[string]any)
	if !ok {
		return ""
	}
	field := "items"
	if plan.Application.Collection.ItemsField != "" {
		field = plan.Application.Collection.ItemsField
	}
	if items, ok := object[field].([]any); ok && len(items) > 0 {
		return previewResponseID(items[0])
	}
	return ""
}

func previewCookieHeader(cookies []*http.Cookie) string {
	parts := make([]string, 0, len(cookies))
	for _, cookie := range cookies {
		parts = append(parts, cookie.Name+"="+cookie.Value)
	}
	return strings.Join(parts, "; ")
}

func previewMergeCookies(existing, incoming []*http.Cookie) []*http.Cookie {
	values := map[string]*http.Cookie{}
	order := []string{}
	for _, cookie := range append(append([]*http.Cookie{}, existing...), incoming...) {
		if _, ok := values[cookie.Name]; !ok {
			order = append(order, cookie.Name)
		}
		values[cookie.Name] = cookie
	}
	merged := make([]*http.Cookie, 0, len(order))
	for _, name := range order {
		merged = append(merged, values[name])
	}
	return merged
}

func previewCloneStrings(source map[string]string) map[string]string {
	result := map[string]string{}
	for key, value := range source {
		result[key] = value
	}
	return result
}

func previewCloneMap(source map[string]any) map[string]any {
	result := map[string]any{}
	for key, value := range source {
		result[key] = value
	}
	return result
}

func previewKey() ([]byte, error) {
	key := make([]byte, 32)
	_, err := rand.Read(key)
	return key, err
}

type PreviewInput struct {
	PathParameters map[string]string `json:"path_parameters,omitempty"`
	Query          map[string]string `json:"query,omitempty"`
	Body           any               `json:"body,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"`
}

type PreviewStep struct {
	Label   string            `json:"label"`
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    any               `json:"body,omitempty"`
	Note    string            `json:"note,omitempty"`
}

type PreviewTrace struct {
	Available bool          `json:"available"`
	Reason    string        `json:"reason,omitempty"`
	Steps     []PreviewStep `json:"steps,omitempty"`
}

type previewRunner struct {
	plan     model.Plan
	handler  http.Handler
	resource map[string]model.Resource
	cookies  []*http.Cookie
	steps    []PreviewStep
}

func PreviewRun(plan model.Plan, cfg config.Service, operationID string, input PreviewInput) PreviewTrace {
	if cfg.Mode != "deceive" {
		return PreviewTrace{Available: false, Reason: "Preview is unavailable in observe mode because decoy requests would normally be forwarded to the real origin."}
	}
	operation, ok := findPreviewOperation(plan, operationID)
	if !ok || operation.Kind != "decoy" {
		return PreviewTrace{Available: false, Reason: "Live preview is only available for a saved decoy operation."}
	}
	if requiresPathParameter(operation.Action) && len(previewPathParameterNames(operation.Path)) == 0 {
		return PreviewTrace{Available: false, Reason: fmt.Sprintf("Preview is unavailable: %s operations require a path parameter.", operation.Action)}
	}
	cfg.Telemetry = config.Telemetry{}
	cfg.Webhook.Enabled = false
	cfg.Discovery.Enabled = false
	cfg.Origin = "http://127.0.0.1:1"
	sessionKey, err := previewKey()
	if err != nil {
		return PreviewTrace{Available: false, Reason: "Could not initialize an isolated preview session."}
	}
	canaryKey, err := previewKey()
	if err != nil {
		return PreviewTrace{Available: false, Reason: "Could not initialize an isolated preview session."}
	}
	engine, err := New(Options{
		Plan: plan, Config: cfg, Discovery: []byte(`{"openapi":"3.0.0"}`),
		SessionKey: sessionKey, CanaryKey: canaryKey, BlockOrigin: true,
	})
	if err != nil {
		return PreviewTrace{Available: false, Reason: err.Error()}
	}
	runner := &previewRunner{plan: plan, handler: engine.Handler(), resource: map[string]model.Resource{}}
	for _, resource := range plan.Resources {
		runner.resource[resource.ID] = resource
	}

	seededID := ""
	if operation.Action == "get" || operation.Action == "update" || operation.Action == "action" || operation.Action == "delete" {
		if seed, found := previewSibling(plan, operation.Resource, "create"); found {
			step, _ := runner.execute("seed", seed, PreviewInput{Body: previewBody(plan, seed, runner.resource)}, "", false)
			seededID = previewResponseID(step.Body)
		}
	}
	if seededID == "" && operation.Action == "get" {
		if seed, found := previewSibling(plan, operation.Resource, "list"); found {
			step, _ := runner.execute("seed", seed, PreviewInput{}, "", false)
			seededID = previewFirstItemID(plan, step.Body)
		}
	}
	requestInput := input
	if requestInput.Body == nil && (operation.Action == "create" || operation.Action == "update" || operation.Action == "action") {
		requestInput.Body = previewBody(plan, operation, runner.resource)
	}
	targetPathID := seededID
	if targetPathID == "" {
		targetPathID = previewSampleID(operation, runner.resource)
	}
	if _, ok := runner.execute("request", operation, requestInput, targetPathID, true); ok && (operation.Action == "create" || operation.Action == "update" || operation.Action == "action") {
		if list, found := previewSibling(plan, operation.Resource, "list"); found && list.ID != operation.ID {
			runner.execute("read back", list, PreviewInput{}, "", false)
		}
	}
	return PreviewTrace{Available: true, Steps: runner.steps}
}

func (r *previewRunner) execute(label string, operation model.Operation, input PreviewInput, resourceID string, captureInput bool) (PreviewStep, bool) {
	path := operation.Path
	if input.PathParameters == nil {
		input.PathParameters = map[string]string{}
	}
	for _, name := range previewPathParameterNames(path) {
		value := input.PathParameters[name]
		if value == "" {
			value = resourceID
		}
		if value == "" {
			value = previewSampleValue(previewPathParameterSchema(operation, name), "preview")
		}
		path = strings.ReplaceAll(path, "{"+name+"}", url.PathEscape(value))
	}
	query := previewCloneStrings(input.Query)
	for _, parameter := range operation.Parameters {
		if parameter.In == "query" && parameter.Required && query[parameter.Name] == "" {
			query[parameter.Name] = previewSampleValue(parameter.Schema, "preview")
		}
	}
	values := url.Values{}
	for key, value := range query {
		values.Set(key, value)
	}
	if encoded := values.Encode(); encoded != "" {
		path += "?" + encoded
	}
	var body []byte
	if input.Body != nil {
		body, _ = json.Marshal(input.Body)
	}
	request := httptest.NewRequest(operation.Method, path, bytes.NewReader(body))
	request.Host = "preview.invalid"
	if input.Body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	for name, value := range input.Headers {
		request.Header.Set(name, value)
	}
	if request.Header.Get("Cookie") == "" {
		request.Header.Set("Cookie", previewCookieHeader(r.cookies))
	}
	recorder := httptest.NewRecorder()
	r.handler.ServeHTTP(recorder, request)
	response := recorder.Result()
	r.cookies = previewMergeCookies(r.cookies, response.Cookies())
	responseBody := any(nil)
	if len(recorder.Body.Bytes()) > 0 {
		if json.Unmarshal(recorder.Body.Bytes(), &responseBody) != nil {
			responseBody = recorder.Body.String()
		}
	}
	headers := map[string]string{}
	if location := response.Header.Get("Location"); location != "" {
		headers["Location"] = location
	}
	if len(response.Cookies()) > 0 {
		names := make([]string, 0, len(response.Cookies()))
		for _, cookie := range response.Cookies() {
			names = append(names, cookie.Name)
		}
		headers["Set-Cookie"] = "issued: " + strings.Join(names, ", ")
	}
	step := PreviewStep{Label: label, Method: operation.Method, Path: path, Status: recorder.Code, Headers: headers, Body: responseBody}
	if operation.CredentialField != "" {
		step.Note = "Synthetic credential issued for this preview session."
	}
	if captureInput {
		step.Label = operation.ID
	}
	r.steps = append(r.steps, step)
	return step, true
}
