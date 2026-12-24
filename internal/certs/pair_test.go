package certs

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadRefusesKeyOfAnotherCA(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	for _, d := range []string{a, b} {
		if err := Generate(d, false, testExcluded); err != nil {
			t.Fatal(err)
		}
	}
	key, _ := os.ReadFile(filepath.Join(b, KeyFile))
	os.WriteFile(filepath.Join(a, KeyFile), key, 0o600)
	if _, err := Load(a); err == nil {
		t.Error("a certificate with another certificate's key was accepted")
	}
}
