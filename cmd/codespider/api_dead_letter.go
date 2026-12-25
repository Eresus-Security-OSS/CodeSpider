package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/gitea"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/worker"
)

func parseDeadLetterPageParam(r *http.Request, name string, defaultValue int) (int, bool) {
	raw := r.URL.Query().Get(name)
	if raw == "" {
		return defaultValue, true
	}
	value, err := strconv.Atoi(raw)
	return value, err == nil && value >= 0
}

// RegisterDeadLetterAPI installs authenticated operator listing and replay endpoints.
// Session-cookie mutations retain requireAdminToken's CSRF check.
func RegisterDeadLetterAPI(mux *http.ServeMux, adminToken string, pool *worker.Pool) {
	if mux == nil || adminToken == "" || pool == nil {
		return
	}
	mux.HandleFunc("/api/dead-letters", requireAdminToken(adminToken, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		offset, ok := parseDeadLetterPageParam(r, "offset", 0)
		if !ok {
			http.Error(w, "invalid dead-letter offset", http.StatusBadRequest)
			return
		}
		limit, ok := parseDeadLetterPageParam(r, "limit", 1000)
		if !ok || limit < 1 || limit > 1000 {
			http.Error(w, "invalid dead-letter limit", http.StatusBadRequest)
			return
		}
		items, total := pool.ListDeadLettersPage(offset, limit)
		used, capacity := pool.DeadLetterLedgerStatus()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"total": total, "offset": offset, "limit": limit, "items": items, "ledger_used": used, "ledger_capacity": capacity})
	}))
	mux.HandleFunc("/api/dead-letters/requeue", requireAdminToken(adminToken, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || !strings.EqualFold(mediaType, "application/json") {
			http.Error(w, "application/json required", http.StatusUnsupportedMediaType)
			return
		}
		var req struct {
			Owner    string `json:"owner"`
			Repo     string `json:"repo"`
			PRNumber int64  `json:"pr_number"`
			HeadSHA  string `json:"head_sha"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		if err := dec.Decode(&req); err != nil {
			writeDeadLetterDecodeError(w, err)
			return
		}
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			writeDeadLetterDecodeError(w, err)
			return
		}
		if strings.TrimSpace(req.Owner) == "" || strings.TrimSpace(req.Repo) == "" || req.PRNumber <= 0 || strings.TrimSpace(req.HeadSHA) == "" {
			http.Error(w, "invalid dead letter identifier", http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		queued, err := pool.RequeueDeadLetter(ctx, req.Owner, req.Repo, req.PRNumber, req.HeadSHA)
		switch {
		case err == nil:
			w.Header().Set("Content-Type", "application/json")
			if queued {
				w.WriteHeader(http.StatusAccepted)
				_ = json.NewEncoder(w).Encode(map[string]bool{"queued": true, "duplicate": false})
			} else {
				w.WriteHeader(http.StatusOK)
				_ = json.NewEncoder(w).Encode(map[string]bool{"queued": false, "duplicate": true})
			}
		case errors.Is(err, context.DeadlineExceeded):
			http.Error(w, "pull request lookup timed out", http.StatusGatewayTimeout)
		case errors.Is(err, worker.ErrDeadLetterIneligible):
			http.Error(w, "dead letter is not eligible for replay", http.StatusConflict)
		case errors.Is(err, os.ErrNotExist):
			http.Error(w, "dead letter not found", http.StatusNotFound)
		case errors.Is(err, gitea.ErrReviewQueueFull), errors.Is(err, gitea.ErrReviewQueueStorage):
			w.Header().Set("Retry-After", "30")
			http.Error(w, "dead letter replay temporarily unavailable", http.StatusServiceUnavailable)
		default:
			http.Error(w, "dead letter replay failed", http.StatusBadGateway)
		}
	}))
	mux.HandleFunc("/api/dead-letters/dismiss", requireAdminToken(adminToken, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || !strings.EqualFold(mediaType, "application/json") {
			http.Error(w, "application/json required", http.StatusUnsupportedMediaType)
			return
		}
		var req struct {
			Owner    string `json:"owner"`
			Repo     string `json:"repo"`
			PRNumber int64  `json:"pr_number"`
			HeadSHA  string `json:"head_sha"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		if err := dec.Decode(&req); err != nil {
			writeDeadLetterDecodeError(w, err)
			return
		}
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			writeDeadLetterDecodeError(w, err)
			return
		}
		if strings.TrimSpace(req.Owner) == "" || strings.TrimSpace(req.Repo) == "" || req.PRNumber <= 0 || strings.TrimSpace(req.HeadSHA) == "" {
			http.Error(w, "invalid dead letter identifier", http.StatusBadRequest)
			return
		}
		err = pool.DismissDeadLetter(req.Owner, req.Repo, req.PRNumber, req.HeadSHA)
		switch {
		case err == nil:
			w.WriteHeader(http.StatusNoContent)
		case errors.Is(err, worker.ErrDeadLetterActive):
			http.Error(w, "dead letter is still active", http.StatusConflict)
		case errors.Is(err, os.ErrNotExist):
			http.Error(w, "dead letter not found", http.StatusNotFound)
		default:
			http.Error(w, "dead letter dismissal failed", http.StatusInternalServerError)
		}
	}))
}

func writeDeadLetterDecodeError(w http.ResponseWriter, err error) {
	var maxBytesErr *http.MaxBytesError
	if errors.As(err, &maxBytesErr) {
		http.Error(w, "dead letter request too large", http.StatusRequestEntityTooLarge)
		return
	}
	http.Error(w, "invalid dead letter identifier", http.StatusBadRequest)
}
