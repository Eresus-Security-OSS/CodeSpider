package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/pilot"
)

const maxPilotRequestBytes = 16 << 10

func registerPilotAPI(mux *http.ServeMux, adminToken string, store *pilot.Store) {
	// A missing token makes the existing auth helper intentionally public. Pilot
	// enrollment is opt-in, so omit these routes entirely in that configuration.
	if mux == nil || adminToken == "" || store == nil {
		return
	}

	mux.HandleFunc("/api/pilot/start", requireAdminToken(adminToken, func(w http.ResponseWriter, r *http.Request) {
		if !pilotMethod(w, r, http.MethodPost) || !pilotJSONRequest(w, r) {
			return
		}
		var req struct {
			Repo string `json:"repo"`
		}
		if !decodePilotJSON(w, r, &req) {
			return
		}
		enrollment, err := store.Start(req.Repo)
		if err != nil {
			switch {
			case errors.Is(err, pilot.ErrInvalidRepo):
				writePilotError(w, http.StatusBadRequest, "repo must be owner/name")
			case errors.Is(err, pilot.ErrExpired), errors.Is(err, pilot.ErrLimitExceeded):
				writePilotError(w, http.StatusConflict, "pilot cannot be started")
			default:
				writePilotError(w, http.StatusInternalServerError, "pilot start failed")
			}
			return
		}
		writePilotJSON(w, http.StatusOK, enrollment)
	}))

	mux.HandleFunc("/api/pilot/report", requireAdminToken(adminToken, func(w http.ResponseWriter, r *http.Request) {
		if !pilotMethod(w, r, http.MethodGet) {
			return
		}
		repos, ok := r.URL.Query()["repo"]
		if !ok || len(repos) != 1 || strings.TrimSpace(repos[0]) == "" {
			writePilotError(w, http.StatusBadRequest, "repo is required")
			return
		}
		report, err := store.Report(repos[0])
		if err != nil {
			switch {
			case errors.Is(err, pilot.ErrInvalidRepo):
				writePilotError(w, http.StatusBadRequest, "repo must be owner/name")
			case errors.Is(err, pilot.ErrNotEnrolled):
				writePilotError(w, http.StatusNotFound, "pilot not found")
			default:
				writePilotError(w, http.StatusInternalServerError, "pilot report failed")
			}
			return
		}
		writePilotJSON(w, http.StatusOK, report)
	}))

	mux.HandleFunc("/api/pilot/feedback", requireAdminToken(adminToken, func(w http.ResponseWriter, r *http.Request) {
		if !pilotMethod(w, r, http.MethodPost) || !pilotJSONRequest(w, r) {
			return
		}
		var req struct {
			Repo      string `json:"repo"`
			PRKey     string `json:"pr_key"`
			SHA       string `json:"sha"`
			FindingID string `json:"finding_id"`
			Feedback  string `json:"feedback"`
		}
		if !decodePilotJSON(w, r, &req) {
			return
		}
		err := store.SetFeedback(req.Repo, pilot.Feedback{
			PRKey:     req.PRKey,
			SHA:       req.SHA,
			FindingID: req.FindingID,
			Feedback:  req.Feedback,
		})
		if err != nil {
			switch {
			case errors.Is(err, pilot.ErrInvalidRepo), errors.Is(err, pilot.ErrInvalidFeedback):
				writePilotError(w, http.StatusBadRequest, "invalid repo or feedback")
			case errors.Is(err, pilot.ErrNotEnrolled), errors.Is(err, pilot.ErrNotFound):
				writePilotError(w, http.StatusNotFound, "pilot finding not found")
			default:
				writePilotError(w, http.StatusInternalServerError, "pilot feedback failed")
			}
			return
		}
		writePilotJSON(w, http.StatusOK, map[string]bool{"updated": true})
	}))
}

func pilotMethod(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method == method {
		return true
	}
	w.Header().Set("Allow", method)
	writePilotError(w, http.StatusMethodNotAllowed, "method not allowed")
	return false
}

func pilotJSONRequest(w http.ResponseWriter, r *http.Request) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || !strings.EqualFold(mediaType, "application/json") {
		writePilotError(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return false
	}
	return true
}

func decodePilotJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxPilotRequestBytes+1))
	if err != nil {
		writePilotError(w, http.StatusBadRequest, "invalid request body")
		return false
	}
	if len(body) > maxPilotRequestBytes {
		writePilotError(w, http.StatusRequestEntityTooLarge, "request body too large")
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		writePilotError(w, http.StatusBadRequest, "invalid json")
		return false
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		writePilotError(w, http.StatusBadRequest, "invalid json")
		return false
	}
	return true
}

func writePilotJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writePilotError(w http.ResponseWriter, status int, message string) {
	writePilotJSON(w, status, map[string]string{"error": message})
}
