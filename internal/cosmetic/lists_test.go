package cosmetic

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// One list that can't be downloaded keeps its old copy; the others refresh.
func TestUpdateSurvivesOneDeadList(t *testing.T) {
	var big strings.Builder
	for i := range 1000 {
		fmt.Fprintf(&big, "##.new-%d\n", i)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ok" {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, big.String())
	}))
	defer srv.Close()
	old := Lists
	defer func() { Lists = old }()
	Lists = []string{srv.URL + "/ok", srv.URL + "/dead", srv.URL + "/never"}

	dir := t.TempDir()
	path := filepath.Join(dir, ListFile)
	os.WriteFile(path, []byte("! Source: "+Lists[0]+"\n##.stale\n! Source: "+Lists[1]+"\n##.kept\n"), 0o644)
	Update(context.Background(), dir)
	b, _ := os.ReadFile(path)
	s := string(b)
	if !strings.Contains(s, "##.new-999\n") || !strings.Contains(s, "##.kept\n") || strings.Contains(s, "##.stale") {
		t.Errorf("saved lists are wrong (%d bytes)", len(s))
	}
	if Current(dir) {
		t.Error("a list that was never downloaded must be tried again soon")
	}

	Lists = []string{srv.URL + "/dead", srv.URL + "/never"}
	Update(context.Background(), dir)
	if after, _ := os.ReadFile(path); string(after) != s {
		t.Error("the old file must be kept when nothing could be downloaded")
	}
}

func TestStylesheetAllowedOnIsolatedPages(t *testing.T) {
	w := httptest.NewRecorder()
	NewEngine(nil).ServeAsset(w, httptest.NewRequest("GET", "/g.css", nil))
	if got := w.Header().Get("Cross-Origin-Resource-Policy"); got != "cross-origin" {
		t.Errorf("Cross-Origin-Resource-Policy = %q", got)
	}
}
