package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/worker"
)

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
		items := pool.ListDeadLetters()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"total": len(items), "items": items})
	}))
	mux.HandleFunc("/api/dead-letters/requeue", requireAdminToken(adminToken, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Content-Type") != "application/json" && !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json;") {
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
		if err := dec.Decode(&req); err != nil || strings.TrimSpace(req.Owner) == "" || strings.TrimSpace(req.Repo) == "" || req.PRNumber <= 0 || strings.TrimSpace(req.HeadSHA) == "" {
			http.Error(w, "invalid dead letter identifier", http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		err := pool.RequeueDeadLetter(ctx, req.Owner, req.Repo, req.PRNumber, req.HeadSHA)
		switch {
		case err == nil:
			w.WriteHeader(http.StatusAccepted)
		case errors.Is(err, context.DeadlineExceeded):
			http.Error(w, "pull request lookup timed out", http.StatusGatewayTimeout)
		case strings.Contains(err.Error(), "no longer matches") || strings.Contains(err.Error(), "paused") || strings.Contains(err.Error(), "draft pull request"):
			http.Error(w, err.Error(), http.StatusConflict)
		case errors.Is(err, os.ErrNotExist):
			http.Error(w, "dead letter not found", http.StatusNotFound)
		default:
			http.Error(w, "dead letter replay failed", http.StatusBadGateway)
		}
	}))
}
