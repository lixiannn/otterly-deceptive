package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lixiannn/otterly-deceptive/internal/config"
	"github.com/lixiannn/otterly-deceptive/internal/evidence"
)

type Dispatcher struct {
	cfg       config.Webhook
	min       int
	auth      string
	client    *http.Client
	queue     chan evidence.Alert
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	cooldown  time.Duration
	mu        sync.Mutex
	recent    map[string]recentAlert
	enqueued  atomic.Int64
	delivered atomic.Int64
	dropped   atomic.Int64
	failed    atomic.Int64
	now       func() time.Time
}

type recentAlert struct {
	seen     time.Time
	severity int
}

type Counters struct {
	Enqueued  int64 `json:"enqueued"`
	Delivered int64 `json:"delivered"`
	Dropped   int64 `json:"dropped"`
	Failed    int64 `json:"failed"`
}

func New(cfg config.Webhook, cooldown time.Duration, authValue string, now func() time.Time) (*Dispatcher, error) {
	if now == nil {
		now = time.Now
	}
	min, ok := config.ParseSeverity(cfg.MinSeverity)
	if !ok {
		return nil, fmt.Errorf("invalid webhook severity threshold")
	}
	ctx, cancel := context.WithCancel(context.Background())
	d := &Dispatcher{
		cfg: cfg, min: min, auth: authValue, queue: make(chan evidence.Alert, cfg.QueueCapacity),
		ctx: ctx, cancel: cancel, cooldown: cooldown, recent: map[string]recentAlert{}, now: now,
		client: &http.Client{Timeout: cfg.Timeout.Duration, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }},
	}
	if cfg.Enabled {
		d.wg.Add(1)
		go d.worker()
	}
	return d, nil
}

func (d *Dispatcher) Enqueue(alert evidence.Alert) {
	if !d.cfg.Enabled || alert.SeverityValue < d.min {
		return
	}
	clientAddress := alert.ClientAddress
	if !d.cfg.IncludeClientAddress {
		alert.ClientAddress = ""
	}
	key := alert.SessionID
	if key == "" {
		key = clientAddress
	}
	if key == "" {
		key = alert.OperationID
	}
	d.mu.Lock()
	now := d.now()
	if previous, exists := d.recent[key]; exists && now.Sub(previous.seen) < d.cooldown && alert.SeverityValue <= previous.severity {
		d.mu.Unlock()
		return
	}
	d.recent[key] = recentAlert{seen: now, severity: alert.SeverityValue}
	if len(d.recent) > 4096 {
		for item, recent := range d.recent {
			if now.Sub(recent.seen) > d.cooldown {
				delete(d.recent, item)
			}
		}
	}
	d.mu.Unlock()
	select {
	case d.queue <- alert:
		d.enqueued.Add(1)
	default:
		d.dropped.Add(1)
	}
}

func (d *Dispatcher) Counters() Counters {
	return Counters{Enqueued: d.enqueued.Load(), Delivered: d.delivered.Load(), Dropped: d.dropped.Load(), Failed: d.failed.Load()}
}

func (d *Dispatcher) Stop() {
	if !d.cfg.Enabled {
		return
	}
	d.cancel()
	d.wg.Wait()
}

func (d *Dispatcher) worker() {
	defer d.wg.Done()
	for {
		select {
		case <-d.ctx.Done():
			return
		case alert := <-d.queue:
			if !d.deliver(alert) {
				d.failed.Add(1)
			} else {
				d.delivered.Add(1)
			}
		}
	}
}

func (d *Dispatcher) deliver(alert evidence.Alert) bool {
	payload, err := json.Marshal(alert)
	if err != nil {
		return false
	}
	for attempt := 1; attempt <= d.cfg.MaxAttempts; attempt++ {
		request, err := http.NewRequestWithContext(d.ctx, http.MethodPost, d.cfg.URL, bytes.NewReader(payload))
		if err != nil {
			return false
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-Otterly-Event-ID", alert.ID)
		if d.auth != "" {
			name := d.cfg.AuthHeaderName
			if name == "" {
				name = "Authorization"
			}
			request.Header.Set(name, d.auth)
		}
		response, err := d.client.Do(request)
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
			_ = response.Body.Close()
			if response.StatusCode >= 200 && response.StatusCode < 300 {
				return true
			}
			err = fmt.Errorf("HTTP %d", response.StatusCode)
		}
		if attempt == d.cfg.MaxAttempts {
			return false
		}
		timer := time.NewTimer(time.Duration(1<<(attempt-1)) * 100 * time.Millisecond)
		select {
		case <-d.ctx.Done():
			timer.Stop()
			return false
		case <-timer.C:
		}
	}
	return false
}
