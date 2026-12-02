package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/pilot"
)

func TestPilotAPIRoundTripRequiresAdminAndAcceptsFindingFeedback(t *testing.T) {
	pilotStore, err := pilot.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerPilotAPI(mux, "pilot-admin", pilotStore)

	unauthorized := servePilotRequest(mux, http.MethodPost, "/api/pilot/start", `{"repo":"acme/api"}`, "", "application/json", nil, "", "")
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized start status = %d, want 401", unauthorized.Code)
	}
	unsupported := servePilotRequest(mux, http.MethodPost, "/api/pilot/start", `{"repo":"acme/api"}`, "pilot-admin", "text/plain", nil, "", "")
	if unsupported.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("wrong content type status = %d, want 415", unsupported.Code)
	}

	started := servePilotRequest(mux, http.MethodPost, "/api/pilot/start", `{"repo":"acme/api"}`, "pilot-admin", "application/json; charset=utf-8", nil, "", "")
	if started.Code != http.StatusOK {
		t.Fatalf("start status = %d, body=%s", started.Code, started.Body.String())
	}
	var enrollment pilot.Enrollment
	if err := json.Unmarshal(started.Body.Bytes(), &enrollment); err != nil || !enrollment.Active || enrollment.Repo != "acme/api" {
		t.Fatalf("unexpected start response: %+v, err=%v", enrollment, err)
	}

	const sha = "0123456789abcdef0123456789abcdef01234567"
	if err := pilotStore.Record("acme/api", pilot.Record{
		PRKey:        "acme/api#4",
		SHA:          sha,
		Result:       "completed",
		FindingTotal: 2,
		Findings: []pilot.Finding{
			{Rule: "CWE-89", Path: "src/query.go", Title: "Untrusted input reaches SQL query"},
			{Rule: "CWE-798", Path: "src/config.go", Title: "password = hunter2"},
		},
	}); err != nil {
		t.Fatal(err)
	}

	unauthorizedReport := servePilotRequest(mux, http.MethodGet, "/api/pilot/report?repo=acme%2Fapi", "", "", "", nil, "", "")
	if unauthorizedReport.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized report status = %d, want 401", unauthorizedReport.Code)
	}
	reportResponse := servePilotRequest(mux, http.MethodGet, "/api/pilot/report?repo=acme%2Fapi", "", "pilot-admin", "", nil, "", "")
	if reportResponse.Code != http.StatusOK {
		t.Fatalf("report status = %d, body=%s", reportResponse.Code, reportResponse.Body.String())
	}
	var report pilot.Report
	if err := json.Unmarshal(reportResponse.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Totals.AnalyzedPRs != 1 || report.Totals.Findings != 2 || len(report.Runs) != 1 || len(report.Runs[0].Findings) != 1 {
		t.Fatalf("unexpected report: %+v", report)
	}
	if strings.Contains(reportResponse.Body.String(), "password = hunter2") {
		t.Fatal("API report exposed an unsafe candidate title")
	}
	finding := report.Runs[0].Findings[0]
	if finding.Rule != "CWE-89" || finding.Path != "src/query.go" || finding.Title != "Untrusted input reaches SQL query" {
		t.Fatalf("unexpected finding: %+v", finding)
	}

	feedbackBody := `{"repo":"acme/api","pr_key":"acme/api#4","sha":"` + sha + `","finding_id":"` + finding.ID + `","feedback":"useful"}`
	feedback := servePilotRequest(mux, http.MethodPost, "/api/pilot/feedback", feedbackBody, "pilot-admin", "application/json", nil, "", "")
	if feedback.Code != http.StatusOK || !strings.Contains(feedback.Body.String(), `"updated":true`) {
		t.Fatalf("feedback response status=%d body=%s", feedback.Code, feedback.Body.String())
	}
	updated, err := pilotStore.Report("acme/api")
	if err != nil || updated.Runs[0].Findings[0].Feedback != "useful" {
		t.Fatalf("feedback was not saved: report=%+v err=%v", updated, err)
	}
	noiseBody := strings.Replace(feedbackBody, `"feedback":"useful"`, `"feedback":"noise"`, 1)
	noiseResponse := servePilotRequest(mux, http.MethodPost, "/api/pilot/feedback", noiseBody, "pilot-admin", "application/json", nil, "", "")
	if noiseResponse.Code != http.StatusOK {
		t.Fatalf("noise feedback status=%d body=%s", noiseResponse.Code, noiseResponse.Body.String())
	}
	updated, err = pilotStore.Report("acme/api")
	if err != nil || updated.Runs[0].Findings[0].Feedback != "noise" {
		t.Fatalf("noise feedback was not saved: report=%+v err=%v", updated, err)
	}

	unknownRepo := servePilotRequest(mux, http.MethodGet, "/api/pilot/report?repo=acme%2Fother", "", "pilot-admin", "", nil, "", "")
	if unknownRepo.Code != http.StatusNotFound {
		t.Fatalf("unknown repo report status = %d, want 404", unknownRepo.Code)
	}
}

func TestPilotAPIUsesConfiguredTokenAndSessionCSRF(t *testing.T) {
	pilotStore, err := pilot.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	publicMux := http.NewServeMux()
	registerPilotAPI(publicMux, "", pilotStore)
	publicResponse := servePilotRequest(publicMux, http.MethodPost, "/api/pilot/start", `{"repo":"acme/api"}`, "", "application/json", nil, "", "")
	if publicResponse.Code != http.StatusNotFound {
		t.Fatalf("empty admin token must leave pilot endpoints unavailable, got %d", publicResponse.Code)
	}

	const adminToken = "operator-token"
	mux := http.NewServeMux()
	registerPilotAPI(mux, adminToken, pilotStore)
	cookieValue, csrf, err := issueSessionToken(adminToken, time.Now().Add(time.Hour).Unix())
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: sessionCookieName, Value: cookieValue}
	crossOrigin := servePilotRequest(mux, http.MethodPost, "http://codespider.local/api/pilot/start", `{"repo":"acme/api"}`, "", "application/json", cookie, csrf, "https://attacker.example")
	if crossOrigin.Code != http.StatusForbidden {
		t.Fatalf("cross-origin session request status = %d, want 403", crossOrigin.Code)
	}
	validOrigin := servePilotRequest(mux, http.MethodPost, "http://codespider.local/api/pilot/start", `{"repo":"acme/api"}`, "", "application/json", cookie, csrf, "http://codespider.local")
	if validOrigin.Code != http.StatusOK {
		t.Fatalf("same-origin session request status = %d, body=%s", validOrigin.Code, validOrigin.Body.String())
	}
}

func TestPilotAPIRejectsOversizedAndUnknownJSON(t *testing.T) {
	pilotStore, err := pilot.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerPilotAPI(mux, "pilot-admin", pilotStore)

	oversized := servePilotRequest(mux, http.MethodPost, "/api/pilot/start", strings.Repeat(" ", maxPilotRequestBytes+1), "pilot-admin", "application/json", nil, "", "")
	if oversized.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized request status = %d, want 413", oversized.Code)
	}
	unknownField := servePilotRequest(mux, http.MethodPost, "/api/pilot/start", `{"repo":"acme/api","summary":"model output"}`, "pilot-admin", "application/json", nil, "", "")
	if unknownField.Code != http.StatusBadRequest {
		t.Fatalf("unknown field status = %d, want 400", unknownField.Code)
	}
}

func servePilotRequest(handler http.Handler, method, target, body, token, contentType string, cookie *http.Cookie, csrf, origin string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, target, strings.NewReader(body))
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	if cookie != nil {
		request.AddCookie(cookie)
	}
	if csrf != "" {
		request.Header.Set("X-CSRF-Token", csrf)
	}
	if origin != "" {
		request.Header.Set("Origin", origin)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}
