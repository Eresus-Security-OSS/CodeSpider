package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/config"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/llm"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/metrics"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/worker"
)

func TestInfistarStatusIsProtectedAndContainsNoCredentials(t *testing.T) {
	const key = "fixture-private-infistar-token"
	const admin = "fixture-private-admin-token"
	cfg := config.Default()
	cfg.LLMProvider, cfg.LLMBaseURL, cfg.LLMAPIKey, cfg.LLMModel = llm.InfistarID, llm.InfistarURL, key, "fixture-review-chat"
	cfg.AdminToken = admin
	client, err := cfg.NewLLMClient()
	if err != nil {
		t.Fatal(err)
	}
	mc := metrics.NewCollector()
	pool := worker.NewPool(worker.Config{Workers: 1, Metrics: mc})
	handler := buildHTTPHandler(cfg, pool, nil, mc, nil, nil, nil, nil, nil, nil, &daemonLifecycle{}, client)
	for _, authorised := range []bool{false, true} {
		res := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/status", nil)
		if authorised {
			req.Header.Set("Authorization", "Bearer "+admin)
		}
		handler.ServeHTTP(res, req)
		if strings.Contains(res.Body.String(), key) || strings.Contains(res.Body.String(), admin) {
			t.Fatal("a credential appeared in the status response")
		}
		if !authorised {
			if res.Code != http.StatusUnauthorized {
				t.Fatalf("status bypassed admin authentication: %d", res.Code)
			}
			continue
		}
		var status struct {
			Provider string             `json:"llm_provider"`
			Model    string             `json:"model"`
			Usage    *llm.InfistarStats `json:"infistar_usage"`
		}
		if err := json.Unmarshal(res.Body.Bytes(), &status); res.Code != http.StatusOK || err != nil ||
			status.Provider != llm.InfistarName || status.Model != cfg.LLMModel || status.Usage == nil {
			t.Fatalf("status did not identify the active provider and usage: HTTP %d, %v", res.Code, err)
		}
	}
}
