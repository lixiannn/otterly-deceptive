package telemetry

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

type Writer struct {
	mu        sync.Mutex
	audit     io.Writer
	alerts    io.Writer
	auditFile *os.File
	alertFile *os.File
}

func Open(auditPath, alertPath string) (*Writer, error) {
	writer := &Writer{audit: io.Discard, alerts: io.Discard}
	var err error
	if auditPath != "" {
		if err = os.MkdirAll(filepath.Dir(auditPath), 0o750); err != nil {
			return nil, err
		}
		writer.auditFile, err = os.OpenFile(auditPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, fmt.Errorf("open audit log: %w", err)
		}
		writer.audit = writer.auditFile
	}
	if alertPath != "" {
		if err = os.MkdirAll(filepath.Dir(alertPath), 0o750); err != nil {
			writer.Close()
			return nil, err
		}
		writer.alertFile, err = os.OpenFile(alertPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			writer.Close()
			return nil, fmt.Errorf("open alert log: %w", err)
		}
		writer.alerts = writer.alertFile
	}
	return writer, nil
}

func (w *Writer) Audit(event any) error { return w.write(w.audit, event) }
func (w *Writer) Alert(event any) error { return w.write(w.alerts, event) }

func (w *Writer) write(destination io.Writer, event any) error {
	data, err := json.Marshal(event)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	w.mu.Lock()
	defer w.mu.Unlock()
	_, err = destination.Write(data)
	return err
}

func (w *Writer) Close() {
	if w.auditFile != nil {
		_ = w.auditFile.Close()
	}
	if w.alertFile != nil {
		_ = w.alertFile.Close()
	}
}
