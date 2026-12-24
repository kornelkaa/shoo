//go:build !windows

package main

// What macOS and Linux have in common: root, sudo and file owners.

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"shoo/internal/stats"
)

const notAdminHint = "without sudo; it asks for your password when needed"

// isAdmin reports whether shoo is running with admin rights.
var isAdmin = func() bool { return os.Geteuid() == 0 }

// dataBase is the folder shoo's own folder goes in: ~/Library/Application
// Support (macOS) or ~/.config (Linux).
func dataBase() (string, error) { return os.UserConfigDir() }

// attachConsole is only needed on Windows, where the admin step can't share
// the terminal by itself.
func attachConsole(int) {}

// notePID has nothing to do here: launchd and systemd know what they started.
func notePID(string) {}

// chooseAddr is the proxy address setup saves: the usual one.
func chooseAddr() (string, error) { return defaultAddr, nil }

// run runs a system tool, showing its output.
func run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}

func sudoRun(args ...string) error {
	sudo := exec.Command("sudo", args...)
	sudo.Stdin, sudo.Stdout, sudo.Stderr = os.Stdin, os.Stdout, os.Stderr
	return sudo.Run()
}

// ownedByRoot reports whether only an admin can change the file at path
// (and the folder it is in).
func ownedByRoot(path string) bool {
	for _, p := range []string{path, filepath.Dir(path)} {
		fi, err := os.Stat(p)
		if err != nil {
			return false
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || fi.Mode().Perm()&0o022 != 0 {
			return false
		}
	}
	return true
}

// notRunningElsewhere fails if a proxy that isn't the background service
// (e.g. `shoo run` in a terminal) holds the address.
func notRunningElsewhere(pacURL string) error {
	for i := 0; i < 20 && !agentLoaded() && proxyAnswers(pacURL); i++ {
		time.Sleep(250 * time.Millisecond) // the old service is shutting down
	}
	if !agentLoaded() && proxyAnswers(pacURL) {
		return errors.New("shoo is already running in a Terminal window: stop it with Ctrl+C, then run `shoo setup` again")
	}
	return nil
}

// dnsExtraAddrs are further addresses for the DNS server, none here.
var dnsExtraAddrs []string

func systemDir() string  { return sysDir }
func dnsLogFile() string { return dnsLogPath }
func dnsBinary() string  { return filepath.Join(sysDir, "shoo") }

// dnsStatsFile is where the DNS server counts what it blocked for the user
// whose shoo folder is dir. It runs as that user.
func dnsStatsFile(dir string) string { return filepath.Join(dir, stats.DNSFile) }

// dnsMain is `shoo dns`, which blocks for one user's folder here.
func dnsMain(dir string) error {
	if dir == "" {
		var err error
		if dir, err = dataDir(); err != nil {
			return err
		}
	}
	// The system service writes its log to a file. Keep it from growing
	// without end.
	if fi, err := os.Stderr.Stat(); err == nil && fi.Mode().IsRegular() && fi.Size() > maxLogBytes {
		os.Stderr.Truncate(0)
	}
	return runDNS([]string{dir}, os.Stderr)
}

// dnsPrivileges runs before the DNS port opens; the function it returns runs
// after, and gives up root if shoo has it (macOS: Linux's service never does).
func dnsPrivileges(dir string) (func() error, error) {
	uid, gid, err := dirOwner(dir)
	if err != nil {
		return nil, err
	}
	return func() error {
		if os.Geteuid() == 0 {
			return dropPrivileges(uid, gid)
		}
		return nil
	}, nil
}

// dirOwner is the user who owns dir; the DNS server runs as that user.
func dirOwner(dir string) (uid, gid int, err error) {
	fi, err := os.Stat(dir)
	if err != nil {
		return 0, 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, errors.New("can't read the owner of " + dir)
	}
	if st.Uid == 0 {
		return 0, 0, fmt.Errorf("%s belongs to root; it should be in your home folder", dir)
	}
	return int(st.Uid), int(st.Gid), nil
}

func dropPrivileges(uid, gid int) error {
	if err := syscall.Setgroups([]int{gid}); err != nil {
		return fmt.Errorf("dropping admin rights: %w", err)
	}
	if err := syscall.Setgid(gid); err != nil {
		return fmt.Errorf("dropping admin rights: %w", err)
	}
	if err := syscall.Setuid(uid); err != nil {
		return fmt.Errorf("dropping admin rights: %w", err)
	}
	if syscall.Setuid(0) == nil {
		return errors.New("dropping admin rights failed")
	}
	return nil
}

// copyBinary (root) copies the shoo binary into the root-owned folder,
// replacing the old copy atomically.
func copyBinary(exe, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	src, err := os.ReadFile(exe)
	if err != nil {
		return err
	}
	tmp := dst + ".new"
	if err := os.WriteFile(tmp, src, 0o755); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}
