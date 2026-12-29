package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/config"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/llm"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/skills"
)

func runDoctorCLI(args []string, out, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("f", "", "Path to codespider.yaml")
	strictConfig := fs.Bool("strict-config", false, "Reject unknown and malformed configuration entries, as at daemon startup")
	repo := fs.String("repo", "", "Repository to check (owner/repo); defaults to the sole configured repository")
	configOnly := fs.Bool("config-only", false, "Validate local configuration without network requests")
	modelOnly := fs.Bool("model-only", false, "Check only the configured model endpoint")
	forgeOnly := fs.Bool("forge-only", false, "Check only the configured forge repository")
	localOnly := fs.Bool("local-only", false, "Check local data directory and configured skills without network access")
	jsonMode := fs.Bool("json", false, "Print a stable JSON diagnostic report")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 || (*configOnly && (*repo != "" || *modelOnly || *forgeOnly || *localOnly)) || (*modelOnly && (*repo != "" || *forgeOnly || *localOnly)) || (*forgeOnly && *localOnly) {
		if *jsonMode {
			return writeDoctorJSONFailure(out, stderr, 2, "arguments", "choose one diagnostic mode; -forge-only may be combined with -repo")
		}
		fmt.Fprintln(stderr, "doctor: choose one diagnostic mode; -forge-only may be combined with -repo")
		return 2
	}
	loadConfig := config.LoadFromFile
	if *strictConfig {
		loadConfig = config.LoadStrictFromFile
	}
	cfg, err := loadConfig(config.ResolvePath(*configPath))
	if err != nil {
		if *jsonMode {
			return writeDoctorJSONFailure(out, stderr, 1, "config", "could not read or validate YAML configuration")
		}
		if errors.Is(err, os.ErrNotExist) {
			fmt.Fprintln(stderr, "FAIL config: file not found; copy codespider.example.yaml or pass -f")
		} else {
			fmt.Fprintln(stderr, "FAIL config: could not read or validate YAML; check the required fields and environment variables against codespider.example.yaml")
		}
		return 1
	}
	forgeURL, modelURL := forgeAPIURL(cfg), cfg.LLMBaseURL
	if !*modelOnly && !*localOnly && !doctorValidURL(forgeURL) || !*forgeOnly && !*localOnly && !doctorValidURL(modelURL) {
		if *jsonMode {
			return writeDoctorJSONFailure(out, stderr, 1, "config", "checked service URL is invalid")
		}
		fmt.Fprintln(stderr, "FAIL config: checked service URL must be HTTP(S) without embedded credentials, query strings, or fragments")
		return 1
	}
	var tokenSource func(context.Context) (string, error)
	if !*modelOnly && !*localOnly {
		_, tokenSource, err = newForgeProvider(cfg)
		if err != nil {
			if *jsonMode {
				return writeDoctorJSONFailure(out, stderr, 1, "config", "forge credentials could not be loaded")
			}
			fmt.Fprintln(stderr, "FAIL config: GitHub App key could not be loaded; check the key path and PEM format")
			return 1
		}
	}
	if *jsonMode {
		return runDoctorJSON(cfg, *configOnly, *modelOnly, *forgeOnly, *localOnly, *repo, out, stderr, tokenSource)
	}
	if *localOnly {
		fmt.Fprintln(out, "OK config: YAML loaded; credentials not used")
		return runDoctorLocal(cfg, out, stderr)
	}
	fmt.Fprintln(out, "OK config: YAML and local credentials loaded")
	if *configOnly {
		return 0
	}
	if *modelOnly {
		client := doctorHTTPClient()
		if err := doctorModel(client, cfg, out); err != nil {
			fmt.Fprintf(stderr, "FAIL model: %v\n", err)
			return 1
		}
		return 0
	}
	if *repo == "" {
		if repos := forgeRepos(cfg); len(repos) == 1 {
			*repo = repos[0]
		} else {
			fmt.Fprintln(stderr, "doctor: pass -repo owner/repo to choose a repository")
			return 2
		}
	}
	owner, name, ok := strings.Cut(*repo, "/")
	if !ok || owner == "" || name == "" || owner == "." || owner == ".." || name == "." || name == ".." || strings.ContainsAny(*repo, "\\\t\r\n ") || strings.Contains(name, "/") {
		fmt.Fprintln(stderr, "doctor: expected -repo owner/repo")
		return 2
	}

	client := doctorHTTPClient()
	_, forgeErr := doctorForge(client, tokenSource, cfg.ForgeProvider, forgeURL, owner, name, out)
	var modelErr error
	if !*forgeOnly {
		modelErr = doctorModel(client, cfg, out)
	}
	if forgeErr != nil {
		fmt.Fprintf(stderr, "FAIL forge: %v\n", forgeErr)
	}
	if modelErr != nil {
		fmt.Fprintf(stderr, "FAIL model: %v\n", modelErr)
	}
	fmt.Fprintln(out, "NOT CHECKED: webhook delivery and permission to post reviews (no writes performed)")
	if forgeErr != nil || modelErr != nil {
		return 1
	}
	return 0
}

type doctorCheck struct {
	Name       string `json:"name"`
	Status     string `json:"status"`
	Message    string `json:"message,omitempty"`
	Permission string `json:"permission,omitempty"`
}

type doctorReport struct {
	Status string        `json:"status"`
	Checks []doctorCheck `json:"checks"`
}

func writeDoctorJSONFailure(out, stderr io.Writer, code int, name, message string) int {
	status := "failed"
	if code == 2 {
		status = "invalid"
	}
	report := doctorReport{Status: status, Checks: []doctorCheck{{Name: name, Status: status, Message: message}}}
	encoder := json.NewEncoder(out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(report); err != nil {
		fmt.Fprintln(stderr, "doctor: could not write JSON report")
		return 1
	}
	return code
}

func runDoctorJSON(cfg config.Config, configOnly, modelOnly, forgeOnly, localOnly bool, repo string, out, stderr io.Writer, tokenSource func(context.Context) (string, error)) int {
	report := doctorReport{Status: "ok"}
	add := func(name, status, message string) {
		report.Checks = append(report.Checks, doctorCheck{Name: name, Status: status, Message: message})
		if status == "failed" {
			report.Status = "failed"
		}
	}
	add("config", "ok", "YAML configuration loaded")
	code := 0
	if localOnly {
		report.Checks[0].Message = "local configuration loaded"
		report.Checks = append(report.Checks, doctorLocalChecks(cfg)[1:]...)
		for _, check := range report.Checks {
			if check.Status == "failed" {
				report.Status = "failed"
				code = 1
			}
		}
	} else if modelOnly {
		var modelOutput bytes.Buffer
		if err := doctorModel(doctorHTTPClient(), cfg, &modelOutput); err != nil {
			add("model", "failed", err.Error())
			code = 1
		} else {
			add("model", "ok", strings.TrimSpace(modelOutput.String()))
		}
	} else if !configOnly {
		if repo == "" {
			if repos := forgeRepos(cfg); len(repos) == 1 {
				repo = repos[0]
			} else {
				add("forge", "failed", "pass -repo owner/repo to choose a repository")
				code = 2
			}
		}
		if code == 0 {
			owner, name, ok := strings.Cut(repo, "/")
			if !ok || owner == "" || name == "" || owner == "." || owner == ".." || name == "." || name == ".." || strings.ContainsAny(repo, "\\\t\r\n ") || strings.Contains(name, "/") {
				add("forge", "failed", "expected -repo owner/repo")
				code = 2
			} else {
				client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
				var forgeOutput, modelOutput bytes.Buffer
				permission, forgeErr := doctorForge(client, tokenSource, cfg.ForgeProvider, forgeAPIURL(cfg), owner, name, &forgeOutput)
				var modelErr error
				if !forgeOnly {
					modelErr = doctorModel(client, cfg, &modelOutput)
				}
				if forgeErr != nil {
					report.Checks = append(report.Checks, doctorCheck{Name: "forge", Status: "failed", Message: forgeErr.Error(), Permission: "unknown"})
					report.Status = "failed"
					code = 1
				} else {
					report.Checks = append(report.Checks, doctorCheck{Name: "forge", Status: "ok", Message: strings.TrimSpace(forgeOutput.String()), Permission: permission})
				}
				if !forgeOnly {
					if modelErr != nil {
						add("model", "failed", modelErr.Error())
						code = 1
					} else {
						add("model", "ok", strings.TrimSpace(modelOutput.String()))
					}
				}
				if !forgeOnly {
					add("writes", "not_checked", "webhook delivery and permission to post reviews are not tested; no writes performed")
				}
			}
		}
	}
	encoder := json.NewEncoder(out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(report); err != nil {
		fmt.Fprintln(stderr, "doctor: could not write JSON report")
		return 1
	}
	return code
}

func runDoctorLocal(cfg config.Config, out, stderr io.Writer) int {
	checks := doctorLocalChecks(cfg)
	code := 0
	for _, check := range checks {
		fmt.Fprintf(out, "%s %s: %s\n", strings.ToUpper(check.Status), check.Name, check.Message)
		if check.Status == "failed" {
			code = 1
		}
	}
	if code != 0 {
		fmt.Fprintln(stderr, "doctor: local readiness checks failed")
	}
	return code
}

func doctorLocalChecks(cfg config.Config) []doctorCheck {
	checks := []doctorCheck{{Name: "config", Status: "ok", Message: "local configuration loaded"}}
	dir, err := os.Open(cfg.DataDir)
	if err != nil {
		checks = append(checks, doctorCheck{Name: "data_dir", Status: "failed", Message: "configured data directory is missing or unreadable"})
	} else {
		_, readErr := dir.Readdirnames(1)
		_ = dir.Close()
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			checks = append(checks, doctorCheck{Name: "data_dir", Status: "failed", Message: "configured data directory is unreadable"})
		} else {
			checks = append(checks, doctorCheck{Name: "data_dir", Status: "ok", Message: "directory exists and can be read"})
		}
	}
	loaded, err := skills.LoadSelected(cfg.AgentSkillsDir, cfg.AgentDefaultSkills)
	if err != nil {
		checks = append(checks, doctorCheck{Name: "skills", Status: "failed", Message: "one or more configured skills are unavailable"})
	} else {
		checks = append(checks, doctorCheck{Name: "skills", Status: "ok", Message: fmt.Sprintf("%d configured skills available", len(loaded))})
	}
	return checks
}

func doctorHTTPClient() *http.Client {
	return &http.Client{
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func doctorValidURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && u.User == nil && !u.ForceQuery && u.RawQuery == "" && u.Fragment == ""
}

// GitHub REST and Gitea Swagger expose repository metadata, including optional
// permissions.push, on GET /repos/{owner}/{repo} (under /api/v1 for Gitea).
func doctorForge(client *http.Client, tokenSource func(context.Context) (string, error), provider, baseURL, owner, name string, out io.Writer) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), client.Timeout)
	defer cancel()
	token, err := tokenSource(ctx)
	if err != nil {
		return "unknown", errors.New("could not obtain a GitHub App installation token; check app and installation settings")
	}
	prefix, scheme, accept := "/api/v1", "token", "application/json"
	if provider == "github" {
		prefix, scheme, accept = "", "Bearer", "application/vnd.github+json"
	}
	var result struct {
		FullName    string `json:"full_name"`
		Permissions struct {
			Push *bool `json:"push"`
		} `json:"permissions"`
	}
	endpoint := baseURL + prefix + "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(name)
	if err := doctorGet(ctx, client, endpoint, scheme+" "+token, accept, &result); err != nil {
		return "unknown", fmt.Errorf("repository lookup failed: %w; check the forge URL, token, and repository access", err)
	}
	if !strings.EqualFold(result.FullName, owner+"/"+name) {
		return "unknown", errors.New("forge did not return metadata for the requested repository")
	}
	fmt.Fprintln(out, "OK forge: repository metadata is readable")
	if result.Permissions.Push == nil {
		fmt.Fprintln(out, "INFO forge: repository push permission was not reported")
		return "unknown", nil
	}
	if *result.Permissions.Push {
		fmt.Fprintln(out, "INFO forge: repository push permission reported as true")
		return "granted", nil
	}
	fmt.Fprintln(out, "INFO forge: repository push permission reported as false")
	return "denied", nil
}

// OpenAI-compatible GET /models uses Bearer auth and returns data[].id.
// Listing models does not run inference or prove chat-completions compatibility.
func doctorModel(client *http.Client, cfg config.Config, out io.Writer) error {
	if cfg.LLMProvider == llm.InfistarID {
		modelClient, err := cfg.NewLLMClient()
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), client.Timeout)
		defer cancel()
		models, err := modelClient.Models(ctx)
		if err != nil {
			return err
		}
		primary, fast := false, cfg.LLMFastModel == ""
		for _, model := range models {
			primary = primary || model == cfg.LLMModel
			fast = fast || model == cfg.LLMFastModel
		}
		if !primary || !fast {
			return errors.New("configured model not listed; check llm.model and llm.fast_model with codespider providers infistar models")
		}
		fmt.Fprintln(out, "OK model: Infistar credentials accepted and configured model IDs listed; inference not tested")
		return nil
	}
	var result struct {
		Data *[]struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	auth := ""
	if cfg.LLMAPIKey != "" {
		auth = "Bearer " + cfg.LLMAPIKey
	}
	if err := doctorGet(context.Background(), client, cfg.LLMBaseURL+"/models", auth, "application/json", &result); err != nil {
		return fmt.Errorf("could not list models: %w; check llm.base_url, credentials, and GET /models support", err)
	}
	if result.Data == nil {
		return errors.New("GET /models did not return a model list")
	}
	primary, fast := false, cfg.LLMFastModel == ""
	for _, model := range *result.Data {
		primary = primary || model.ID == cfg.LLMModel
		fast = fast || model.ID == cfg.LLMFastModel
	}
	if !primary || !fast {
		return errors.New("configured model not listed; check llm.model and llm.fast_model against GET /models")
	}
	fmt.Fprintln(out, "OK model: configured model IDs listed; inference not tested")
	return nil
}

func doctorGet(ctx context.Context, client *http.Client, endpoint, auth, accept string, result any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return errors.New("invalid request URL")
	}
	req.Header.Set("Accept", accept)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("connection failed or timed out")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	const maxBody = 2 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil || len(raw) > maxBody || json.Unmarshal(raw, result) != nil {
		return errors.New("invalid or oversized JSON response")
	}
	return nil
}
