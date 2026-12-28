package security

import (
	"os"
	"slices"
	"strings"
	"testing"
)

func TestSubprocessEnvOmitsInfistarCredential(t *testing.T) {
	const key = "fixture-private-key"
	t.Setenv(InfistarAPIKeyEnv, key)
	t.Setenv("CODESPIDER_HELPER_TEST_SETTING", "retained")
	child := SubprocessEnv()
	if slices.ContainsFunc(child, func(entry string) bool { return strings.Contains(entry, key) }) {
		t.Fatal("Infistar credential inherited by child")
	}
	if !slices.Contains(child, "CODESPIDER_HELPER_TEST_SETTING=retained") || os.Getenv(InfistarAPIKeyEnv) != key {
		t.Fatal("credential filtering modified the parent or removed unrelated settings")
	}
}
