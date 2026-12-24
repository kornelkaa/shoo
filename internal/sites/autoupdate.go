package sites

import (
	"bufio"
	"context"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Sources returns the list URLs the current block list was downloaded from,
// which say what level it is.
func Sources(dir string) []string {
	f, err := os.Open(filepath.Join(dir, BlocklistFile))
	if err != nil {
		return nil
	}
	defer f.Close()
	var urls []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "#") {
			break // the header is only at the top
		}
		if u, ok := strings.CutPrefix(line, "# Source: "); ok {
			urls = append(urls, strings.TrimSpace(u))
		}
	}
	return urls
}

// AutoUpdate refreshes the block list when it is older than maxAge or wasn't
// downloaded from urls() (the level changed), checking once a day. A failed download keeps the old list. Handler.Watch picks up
// the new file.
func AutoUpdate(ctx context.Context, dir string, maxAge time.Duration, urls func() []string, logger *log.Logger) {
	timer := time.NewTimer(time.Minute) // let the proxy start first
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		next := 24 * time.Hour
		if want := urls(); needsUpdate(dir, maxAge, want) {
			if n, err := Update(ctx, dir, want); err != nil {
				logger.Printf("refreshing ad-domain lists failed (keeping the old ones): %v", err)
				next = retryAfter
			} else {
				logger.Printf("refreshed ad-domain lists: %d domains", n)
			}
		}
		timer.Reset(next)
	}
}

// retryAfter is how soon a failed refresh is tried again (offline at login,
// say), instead of waiting a whole day.
const retryAfter = time.Hour

func needsUpdate(dir string, maxAge time.Duration, urls []string) bool {
	fi, err := os.Stat(filepath.Join(dir, BlocklistFile))
	return err != nil || time.Since(fi.ModTime()) > maxAge || !slices.Equal(Sources(dir), urls)
}
