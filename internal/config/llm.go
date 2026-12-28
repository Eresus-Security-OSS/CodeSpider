package config

import (
	"errors"
	"io"
	"os"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/llm"
)

const LLMProviderCompatible = "openai-compatible"

func (c *Config) applyLLMDefaults(baseSet, modelSet bool) {
	if c.LLMProvider == llm.InfistarID {
		if !baseSet {
			c.LLMBaseURL = llm.InfistarURL
		}
		if !modelSet {
			c.LLMModel = ""
		}
	}
}

func (c *Config) loadLLMCredential() error {
	if c.LLMProvider != llm.InfistarID {
		return nil
	}
	if c.LLMAPIKey != "" {
		return errors.New("remove llm.api_key for Infistar; inject INFISTAR_API_KEY or set llm.infistar_api_key_file")
	}
	if c.infistarKeyFile == "" {
		c.LLMAPIKey = strings.TrimSpace(os.Getenv(llm.InfistarKeyEnv))
		return nil
	}
	key, err := readInfistarKeyFile(c.infistarKeyFile)
	if err != nil {
		return err
	}
	c.LLMAPIKey = key
	return nil
}

func readInfistarKeyFile(path string) (string, error) {
	const maxKeySize = 4096
	errMode := errors.New("llm.infistar_api_key_file must be a readable private regular file (0400 or 0600 recommended)")
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return "", errMode
	}
	f, err := os.Open(path)
	if err != nil {
		return "", errMode
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || opened.Mode().Perm()&0o077 != 0 {
		return "", errMode
	}
	data, err := io.ReadAll(io.LimitReader(f, maxKeySize+1))
	if err != nil || len(data) > maxKeySize {
		return "", errors.New("could not read llm.infistar_api_key_file or file exceeds 4096 bytes")
	}
	return strings.TrimSpace(string(data)), nil
}

func (c Config) validateLLM(requireModel bool) error {
	var errs []error
	switch c.LLMProvider {
	case "", LLMProviderCompatible:
		if c.LLMBaseURL == "" {
			errs = append(errs, errors.New("llm.base_url is required"))
		}
		if c.LLMStream || c.LLMMaxOutputTokens != 0 || c.infistarKeyFile != "" {
			errs = append(errs, errors.New("llm.stream, llm.max_output_tokens and llm.infistar_api_key_file require llm.provider: infistar"))
		}
	case llm.InfistarID:
		if c.LLMBaseURL == "" {
			errs = append(errs, errors.New("omit llm.base_url to use the default Infistar address, or set an official Infistar HTTPS base URL"))
		} else {
			errs = append(errs, llm.ValidateInfistarURL(c.LLMBaseURL))
		}
		if c.LLMAPIKey == "" {
			errs = append(errs, errors.New("Infistar API key is missing; inject INFISTAR_API_KEY or set llm.infistar_api_key_file"))
		} else if strings.ContainsFunc(c.LLMAPIKey, func(r rune) bool { return r < '!' || r > '~' }) {
			errs = append(errs, errors.New("Infistar API key contains invalid characters"))
		}
		if invalidInfistarModel(c.LLMModel, c.LLMAPIKey) || invalidInfistarModel(c.LLMFastModel, c.LLMAPIKey) {
			errs = append(errs, errors.New("llm.model and llm.fast_model must contain model IDs, not credentials or whitespace"))
		}
		if c.LLMMaxRetries > 8 {
			errs = append(errs, errors.New("Infistar llm.max_retries must be at most 8"))
		}
		if c.LLMTimeout < time.Second || c.LLMTimeout > 15*time.Minute {
			errs = append(errs, errors.New("Infistar llm.timeout_seconds must be between 1 and 900"))
		}
	default:
		errs = append(errs, errors.New("llm.provider must be openai-compatible or infistar"))
	}
	if (requireModel || c.LLMProvider != llm.InfistarID) && c.LLMModel == "" {
		errs = append(errs, errors.New("llm.model is required"))
	}
	if c.LLMMaxRetries < 0 {
		errs = append(errs, errors.New("llm.max_retries must be >= 0"))
	}
	switch c.LLMReasoningEffort {
	case "", "none", "minimal", "low", "medium", "high":
	default:
		errs = append(errs, errors.New("llm.reasoning_effort must be one of none, minimal, low, medium, high"))
	}
	return errors.Join(errs...)
}

func invalidInfistarModel(model, key string) bool {
	return !utf8.ValidString(model) || strings.ContainsFunc(model, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
	}) || key != "" && strings.Contains(model, key)
}

// SameLLMConnection excludes fast_model, which can be reloaded on the existing client.
func (c Config) SameLLMConnection(next Config) bool {
	return c.LLMProvider == next.LLMProvider && c.LLMBaseURL == next.LLMBaseURL &&
		c.LLMAPIKey == next.LLMAPIKey && c.LLMModel == next.LLMModel &&
		c.LLMTimeout == next.LLMTimeout && c.LLMMaxRetries == next.LLMMaxRetries &&
		c.LLMStream == next.LLMStream && c.LLMMaxOutputTokens == next.LLMMaxOutputTokens &&
		c.LLMReasoningEffort == next.LLMReasoningEffort
}

func (c Config) LLMProviderName() string {
	if c.LLMProvider == llm.InfistarID {
		return llm.InfistarName
	}
	return "OpenAI-compatible"
}

func (c Config) NewLLMClient() (*llm.Client, error) {
	if c.LLMProvider == llm.InfistarID {
		client, err := llm.NewInfistarClient(c.LLMBaseURL, c.LLMAPIKey, c.LLMModel, c.LLMTimeout, llm.InfistarOptions{
			Stream:          c.LLMStream,
			MaxTokens:       c.LLMMaxOutputTokens,
			ReasoningEffort: c.LLMReasoningEffort,
		})
		if err != nil {
			return nil, err
		}
		return client.WithRetry(c.LLMMaxRetries, time.Second), nil
	}
	return llm.NewClient(c.LLMBaseURL, c.LLMAPIKey, c.LLMModel, c.LLMTimeout).
		WithRetry(c.LLMMaxRetries, time.Second).
		WithReasoningEffort(c.LLMReasoningEffort), nil
}
