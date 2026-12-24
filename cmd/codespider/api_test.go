package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/store"
)

func TestReviewsAPIExactRepoFilter(t *testing.T) {
	reviews, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"team/api#1", "team/api-tools#2"} {
		if err := reviews.RecordRun(store.RunRecord{PRKey: key, Status: "success"}); err != nil {
			t.Fatal(err)
		}
	}
	mux := http.NewServeMux()
	registerOperationsAPI(mux, "test-token", apiDeps{store: reviews})
	req := httptest.NewRequest(http.MethodGet, "/api/reviews?repo=team%2Fapi&repo_exact=true", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	var response struct {
		Total int               `json:"total"`
		Items []store.RunRecord `json:"items"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &response) != nil {
		t.Fatalf("status=%d body=%q", rec.Code, rec.Body.String())
	}
	if response.Total != 1 || len(response.Items) != 1 || response.Items[0].PRKey != "team/api#1" {
		t.Fatalf("exact repo result=%+v total=%d", response.Items, response.Total)
	}
}

func TestReviewsAPIExactPRSelectorRequiresRepository(t *testing.T) {
	reviews, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"team/api#12", "team/api#123", "team/api-tools#12"} {
		if err := reviews.RecordRun(store.RunRecord{PRKey: key, Status: "success"}); err != nil {
			t.Fatal(err)
		}
	}
	mux := http.NewServeMux()
	registerOperationsAPI(mux, "test-token", apiDeps{store: reviews})
	for _, tc := range []struct {
		query string
		code  int
		want  string
	}{
		{query: "?repo=team%2Fapi&pr=12", code: http.StatusOK, want: "team/api#12"},
		{query: "?pr=12", code: http.StatusBadRequest},
		{query: "?repo=team%2Fapi&pr=12x", code: http.StatusBadRequest},
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/reviews"+tc.query, nil)
		req.Header.Set("Authorization", "Bearer test-token")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != tc.code {
			t.Fatalf("query=%q status=%d want=%d body=%q", tc.query, rec.Code, tc.code, rec.Body.String())
		}
		if tc.want != "" && !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("query=%q body=%q missing %q", tc.query, rec.Body.String(), tc.want)
		}
	}
}

func TestReviewsAPIHeadSHAFilterIsExact(t *testing.T) {
	reviews, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, sha := range []string{"retry-sha", "retry-sha-next"} {
		if err := reviews.RecordRun(store.RunRecord{PRKey: "team/api#12", HeadSHA: sha, Status: "failed"}); err != nil {
			t.Fatal(err)
		}
	}
	mux := http.NewServeMux()
	registerOperationsAPI(mux, "test-token", apiDeps{store: reviews})
	req := httptest.NewRequest(http.MethodGet, "/api/reviews?head_sha=retry-sha", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	var response struct {
		Total int               `json:"total"`
		Items []store.RunRecord `json:"items"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &response) != nil {
		t.Fatalf("status=%d body=%q", rec.Code, rec.Body.String())
	}
	if response.Total != 1 || len(response.Items) != 1 || response.Items[0].HeadSHA != "retry-sha" {
		t.Fatalf("head SHA result=%+v total=%d", response.Items, response.Total)
	}
}

func TestReviewsAPICombinesLifecycleFilters(t *testing.T) {
	reviews, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	records := []store.RunRecord{
		{PRKey: "team/api#12", HeadSHA: "sha-a", Status: "failed", Stage: "review", Reason: "model_timeout"},
		{PRKey: "team/api#12", HeadSHA: "sha-b", Status: "failed", Stage: "review", Reason: "provider_error"},
		{PRKey: "team/api#12", HeadSHA: "sha-c", Status: "failed", Stage: "publish", Reason: "model_timeout"},
	}
	for _, record := range records {
		if err := reviews.RecordRun(record); err != nil {
			t.Fatal(err)
		}
	}
	mux := http.NewServeMux()
	registerOperationsAPI(mux, "test-token", apiDeps{store: reviews})
	req := httptest.NewRequest(http.MethodGet, "/api/reviews?repo=team%2Fapi&pr=12&stage=REVIEW&reason=model_timeout", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	var response struct {
		Total int               `json:"total"`
		Items []store.RunRecord `json:"items"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &response) != nil {
		t.Fatalf("status=%d body=%q", rec.Code, rec.Body.String())
	}
	if response.Total != 1 || len(response.Items) != 1 || response.Items[0].HeadSHA != "sha-a" {
		t.Fatalf("combined lifecycle filters result=%+v total=%d", response.Items, response.Total)
	}
}

func TestReviewsAPIHistoryExportsAreBoundedAndSafe(t *testing.T) {
	reviews, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range []store.RunRecord{
		{PRKey: "team/api#12", HeadSHA: "sha-12", Reason: "=HYPERLINK(\\\"x\\\")", Status: "failed"},
		{PRKey: "team/api#13", HeadSHA: "sha-13", Reason: "ordinary", Status: "success"},
	} {
		if err := reviews.RecordRun(record); err != nil {
			t.Fatal(err)
		}
	}
	mux := http.NewServeMux()
	registerOperationsAPI(mux, "test-token", apiDeps{store: reviews})
	for _, tc := range []struct {
		format string
		query  string
		needle string
	}{
		{format: "csv", query: "?status=failed&limit=1&format=csv", needle: "'=HYPERLINK"},
		{format: "ndjson", query: "?status=success&limit=1&format=ndjson", needle: `"head_sha":"sha-13"`},
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/reviews"+tc.query, nil)
		req.Header.Set("Authorization", "Bearer test-token")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), tc.needle) {
			t.Fatalf("format=%s status=%d body=%q missing=%q", tc.format, rec.Code, rec.Body.String(), tc.needle)
		}
		if (tc.format == "ndjson" && strings.Contains(rec.Body.String(), "sha-12")) ||
			(tc.format == "csv" && strings.Contains(rec.Body.String(), "sha-13")) {
			t.Fatalf("format=%s escaped the filtered bounded page: %q", tc.format, rec.Body.String())
		}
		if rec.Header().Get("Content-Disposition") == "" {
			t.Fatalf("format=%s missing attachment header", tc.format)
		}
	}
}

func TestHandleDryRunRejectsOversizedRequests(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "benign JSON with trailing whitespace", body: `{"repo":"owner/repo","pr_number":1}` + strings.Repeat(" ", (1<<20))},
		{name: "invalid JSON", body: `{"repo":` + strings.Repeat(" ", 1<<20)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/dry-run", strings.NewReader(tc.body))
			rec := httptest.NewRecorder()
			handleDryRun(rec, req, nil)
			if rec.Code != http.StatusRequestEntityTooLarge {
				t.Fatalf("status=%d want=%d body=%q", rec.Code, http.StatusRequestEntityTooLarge, rec.Body.String())
			}
		})
	}
}

func TestReviewsAPIPaginationReportsEffectiveBounds(t *testing.T) {
	reviews, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 3; i++ {
		if err := reviews.RecordRun(store.RunRecord{PRKey: fmt.Sprintf("owner/repo#%d", i), Status: "success"}); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		name       string
		query      string
		wantOffset int
		wantLimit  int
		wantItems  []string
	}{
		{name: "bounded page", query: "?offset=1&limit=1", wantOffset: 1, wantLimit: 1, wantItems: []string{"owner/repo#2"}},
		{name: "invalid bounds use store defaults", query: "?offset=-1&limit=101", wantOffset: 0, wantLimit: 25, wantItems: []string{"owner/repo#3", "owner/repo#2", "owner/repo#1"}},
		{name: "empty page is an array", query: "?offset=3&limit=1", wantOffset: 3, wantLimit: 1, wantItems: []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			registerOperationsAPI(mux, "test-token", apiDeps{store: reviews})
			req := httptest.NewRequest(http.MethodGet, "/api/reviews"+tc.query, nil)
			req.Header.Set("Authorization", "Bearer test-token")
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status=%d want=%d body=%q", rec.Code, http.StatusOK, rec.Body.String())
			}

			var response struct {
				Total  int               `json:"total"`
				Offset int               `json:"offset"`
				Limit  int               `json:"limit"`
				Items  []store.RunRecord `json:"items"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
				t.Fatal(err)
			}
			if response.Total != 3 || response.Offset != tc.wantOffset || response.Limit != tc.wantLimit {
				t.Fatalf("metadata total=%d offset=%d limit=%d", response.Total, response.Offset, response.Limit)
			}
			if response.Items == nil {
				t.Fatal("items is null; want an array")
			}
			if len(response.Items) != len(tc.wantItems) {
				t.Fatalf("got %d items, want %d", len(response.Items), len(tc.wantItems))
			}
			for i, want := range tc.wantItems {
				if response.Items[i].PRKey != want {
					t.Errorf("items[%d].pr_key=%q want=%q", i, response.Items[i].PRKey, want)
				}
			}
		})
	}
}
