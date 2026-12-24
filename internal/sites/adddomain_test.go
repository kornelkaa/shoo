package sites

import (
	"os"
	"path/filepath"
	"testing"
)

// People edit these files by hand, and some editors leave no newline at the end.
func TestAddDomainAfterMissingNewline(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, AllowFile)
	os.WriteFile(path, []byte("old.example.com"), 0o644)
	if err := AddDomain(dir, AllowFile, "new.example.org"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "old.example.com\nnew.example.org\n" {
		t.Errorf("allow.txt = %q", b)
	}
}
