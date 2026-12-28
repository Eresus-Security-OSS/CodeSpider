package security

import (
	"os"
	"slices"
	"strings"
)

const InfistarAPIKeyEnv = "INFISTAR_API_KEY"

// SubprocessEnv keeps the service's Infistar credential out of helpers such as Git and Node.
func SubprocessEnv() []string {
	return slices.DeleteFunc(os.Environ(), func(entry string) bool {
		name, _, _ := strings.Cut(entry, "=")
		return strings.EqualFold(name, InfistarAPIKeyEnv)
	})
}
