package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

const opsAlertTimeout = 10 * time.Second

var errOpsAlertStatus = errors.New("operations alert webhook returned an unsuccessful status")

// StartOpsAlerts periodically reports sustained queue, storage, and upstream failures.
// Alerts contain only fixed operational labels and never include repository data or errors.
func (p *Pool) StartOpsAlerts(ctx context.Context, webhookURL string, interval time.Duration, queueAge time.Duration, streak int64) {
	if strings.TrimSpace(webhookURL) == "" || interval <= 0 {
		return
	}
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		states := map[string]opsAlertState{
			"queue_age":        {},
			"disk_failure":     {},
			"upstream_failure": {},
		}
		var diskCount uint64
		var lastDiskFailure time.Time
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				age, currentDiskCount := p.QueueTelemetry()
				currentStreak := p.opsFailures.Load()
				if queueAge > 0 {
					p.updateOpsAlert(ctx, webhookURL, states, "queue_age", time.Duration(age*float64(time.Second)) >= queueAge)
				}
				if currentDiskCount > diskCount {
					diskCount = currentDiskCount
					lastDiskFailure = time.Now()
				}
				if !lastDiskFailure.IsZero() {
					quiet := time.Since(lastDiskFailure) >= interval
					// Keep retrying an undelivered activation even after disk errors stop.
					// Once sent, retain the incident until recovery is delivered.
					if quiet && states["disk_failure"].active {
						p.updateOpsAlert(ctx, webhookURL, states, "disk_failure", false)
						if !states["disk_failure"].active {
							lastDiskFailure = time.Time{}
						}
					} else {
						p.updateOpsAlert(ctx, webhookURL, states, "disk_failure", true)
					}
				}
				if streak > 0 {
					p.updateOpsAlert(ctx, webhookURL, states, "upstream_failure", currentStreak >= streak)
				}
			}
		}
	}()
}

type opsAlertState struct {
	active      bool
	lastSent    time.Time
	nextAttempt time.Time
}

func (p *Pool) updateOpsAlert(ctx context.Context, webhookURL string, states map[string]opsAlertState, kind string, active bool) {
	p.updateOpsAlertAt(states, kind, active, time.Now(), func(status string) error {
		return sendOpsAlert(ctx, webhookURL, kind, status)
	})
}

func (p *Pool) updateOpsAlertAt(states map[string]opsAlertState, kind string, active bool, now time.Time, send func(status string) error) {
	state := states[kind]
	if !active {
		if !state.active {
			state.nextAttempt = time.Time{}
		}
		if state.active && (state.nextAttempt.IsZero() || !now.Before(state.nextAttempt)) {
			if err := send("recovered"); err != nil {
				p.logger.Warn("failed to send operations alert")
				state.nextAttempt = now.Add(opsAlertRetryDelay)
			} else {
				state = opsAlertState{}
			}
		}
		states[kind] = state
		return
	}
	if !state.nextAttempt.IsZero() && now.Before(state.nextAttempt) {
		states[kind] = state
		return
	}
	if !state.active || now.Sub(state.lastSent) >= opsAlertCooldown {
		if err := send("active"); err != nil {
			p.logger.Warn("failed to send operations alert")
			state.nextAttempt = now.Add(opsAlertRetryDelay)
		} else {
			state.active = true
			state.lastSent = now
			state.nextAttempt = time.Time{}
		}
	}
	states[kind] = state
}

const (
	opsAlertCooldown   = 15 * time.Minute
	opsAlertRetryDelay = 30 * time.Second
)

func sendOpsAlert(ctx context.Context, webhookURL, kind, status string) error {
	payload, err := json.Marshal(map[string]string{"text": "CodeSpider operations alert: " + kind + " " + status, "content": "CodeSpider operations alert: " + kind + " " + status})
	if err != nil {
		return err
	}
	reqCtx, cancel := context.WithTimeout(ctx, opsAlertTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, webhookURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: opsAlertTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return errOpsAlertStatus
	}
	return nil
}
