package stats

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// India is 5:30 ahead of UTC: its hours don't start on a UTC hour.
func TestTodayInHalfHourZone(t *testing.T) {
	now := time.Date(2026, 11, 7, 0, 10, 0, 0, time.FixedZone("IST", 5*3600+1800))
	r := Open(filepath.Join(t.TempDir(), ProxyFile), nil)
	r.now = func() time.Time { return now }
	r.Add(Domain, "ads.example")
	d := r.Snapshot()
	if got := Count(d.Sum(StartOfDay(now), now.Add(time.Hour))); got != 1 {
		t.Errorf("today = %d, want 1", got)
	}
	if h := d.LastHours(now, 2); h[1] != 1 {
		t.Errorf("last hours = %v", h)
	}
}

func TestFailedSaveIsTriedAgain(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "later")
	r := Open(filepath.Join(dir, ProxyFile), nil)
	r.Add(Domain, "ads.example")
	if r.Save() == nil {
		t.Fatal("saving into a missing folder should fail")
	}
	os.Mkdir(dir, 0o700)
	if err := r.Save(); err != nil {
		t.Fatal(err)
	}
	if d, err := Load(filepath.Join(dir, ProxyFile)); err != nil || d.Total[Domain] != 1 {
		t.Errorf("saved = %+v, %v", d, err)
	}
}
