package main

// The questions `shoo setup` asks, and where the answers are kept.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/charmbracelet/huh"

	"shoo/internal/local"
	"shoo/internal/sites"
)

const settingsFile = "settings.json"

// Settings are the choices made in `shoo setup`.
type Settings struct {
	// YouTube blocks YouTube ads. It isn't saved here: off is a YouTube
	// domain in the allow file (sites.SetYouTube), like `shoo allow
	// youtube.com`.
	YouTube bool `json:"-"`
	// Sites is the ad-domain level for other websites: "off" or a key of
	// sites.Levels.
	Sites string `json:"sites"`
	// StartAtLogin runs shoo in the background after login. When false,
	// it runs until logout and is started again with `shoo start`.
	StartAtLogin bool `json:"start_at_login"`
	// Addr is this user's proxy address, chosen by setup (see chooseAddr),
	// so people sharing a computer each have their own proxy.
	Addr string `json:"addr,omitempty"`
}

const sitesOff = "off"

var errNothingOn = errors.New("YouTube and other websites are both off, so shoo would do nothing. Turn one of them on, or remove shoo with `shoo uninstall`")

// youtubeWarning is shown with the YouTube question.
const youtubeWarning = `This can be buggy: sometimes a video won't load, or an ad still plays.
After a while YouTube may notice the ad blocking and stop you from watching
videos until you turn it off.
You can change this later by running ` + "`shoo setup`" + ` again.`

// loadSettings returns the saved settings, or defaults that match an
// existing install (its list level) when nothing is saved yet.
func loadSettings(dir string) Settings {
	off, _ := sites.YouTubeOff(dir)
	s := Settings{YouTube: !off, Sites: sites.DefaultLevel, StartAtLogin: true}
	if b, err := os.ReadFile(filepath.Join(dir, settingsFile)); err == nil {
		saved := Settings{YouTube: s.YouTube}
		// Both off (YouTube turned off later with `shoo allow`) is kept,
		// so setup says so instead of turning other websites on.
		if err := json.Unmarshal(b, &saved); err == nil && saved.validLevel() == nil {
			return saved
		}
	}
	if l := currentLevel(dir); l != "" {
		s.Sites = l
	}
	return s
}

func (s Settings) validLevel() error {
	if _, ok := sites.Levels[s.Sites]; !ok && s.Sites != sitesOff {
		return fmt.Errorf("unknown level %q", s.Sites)
	}
	if s.Addr != "" {
		if err := local.RequireLoopback(s.Addr); err != nil {
			return err
		}
	}
	return nil
}

func (s Settings) valid() error {
	if err := s.validLevel(); err != nil {
		return err
	}
	if !s.YouTube && s.Sites == sitesOff {
		return errNothingOn
	}
	return nil
}

func saveSettings(dir string, s Settings) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(s, "", "  ")
	return os.WriteFile(filepath.Join(dir, settingsFile), append(b, '\n'), 0o644)
}

// currentLevel names the level the downloaded list came from ("" if there is
// no list or it was made from custom URLs).
func currentLevel(dir string) string {
	src := sites.Sources(dir)
	for name, urls := range sites.Levels {
		if slices.Equal(src, urls) {
			return name
		}
	}
	return ""
}

// askSettings shows the setup questions, starting from cur. ok is false if
// the user cancelled.
func askSettings(cur Settings, trusted bool) (s Settings, ok bool, err error) {
	s, ok = cur, true

	perms := permissionsText(trusted)

	form := huh.NewForm(
		huh.NewGroup(
			huh.NewConfirm().
				Title("Block YouTube ads too?").
				Description(youtubeWarning).
				Affirmative("Yes").
				Negative("No").
				Value(&s.YouTube),
			huh.NewSelect[string]().
				Title("Block ads on other websites?").
				Options(
					huh.NewOption("Off       (no other websites)", sitesOff),
					huh.NewOption("Balanced  (~78k ad domains, fewest broken sites)", "balanced"),
					huh.NewOption("Strict    (~280k ad domains, recommended)", "strict"),
					huh.NewOption("Max       (~290k, also blocks more trackers)", "max"),
				).
				Value(&s.Sites).
				Validate(func(level string) error {
					if !s.YouTube && level == sitesOff {
						return errors.New("YouTube is off too, so shoo would do nothing: pick a level")
					}
					return nil
				}),
			huh.NewConfirm().
				Title("Start shoo automatically when you log in?").
				Description("If not, start it with `shoo start` when you want it.").
				Affirmative("Yes").
				Negative("No").
				Value(&s.StartAtLogin),
		),
		huh.NewGroup(
			huh.NewNote().
				Title("Permissions").
				Description(perms),
			huh.NewConfirm().
				Title("Set up shoo now?").
				Affirmative("Yes, continue").
				Negative("Cancel").
				Value(&ok),
		),
	)
	if err := form.Run(); err != nil {
		if errors.Is(err, huh.ErrUserAborted) {
			return cur, false, nil
		}
		return cur, false, err
	}
	return s, ok, nil
}

// interactive reports whether stdin is a terminal a person can answer in.
func interactive() bool {
	fi, err := os.Stdin.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}
