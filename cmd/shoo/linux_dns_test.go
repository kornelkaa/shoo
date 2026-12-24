//go:build linux

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// fakeLinux replaces nmcli and systemctl with scripts, and the system folders
// with temporary ones. DNS points at shoo.
func fakeLinux(t *testing.T, reloadExit string) {
	t.Helper()
	dir := t.TempDir()
	for name, script := range map[string]string{
		"systemctl": "exit 0\n",
		"nmcli":     "case \"$*\" in \"general reload\") exit " + reloadExit + ";; esac\necho running\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	oldAdmin, oldWait, oldUnit, oldSys, oldConf := isAdmin, waitForDNS, dnsUnitPath, sysDir, nmConfPath
	t.Cleanup(func() {
		isAdmin, waitForDNS, dnsUnitPath, sysDir, nmConfPath = oldAdmin, oldWait, oldUnit, oldSys, oldConf
	})
	isAdmin = func() bool { return true }
	waitForDNS = func() bool { return false }
	sysDir = filepath.Join(dir, "sys")
	dnsUnitPath = filepath.Join(dir, "dns.service")
	nmConfPath = filepath.Join(dir, "dns.conf")
	os.Mkdir(sysDir, 0o755)
	os.WriteFile(dnsUnitPath, nil, 0o644)
	os.WriteFile(dnsBinary(), nil, 0o755)
	os.WriteFile(nmConfPath, []byte(nmDNSConf), 0o644)
}

func TestDisableDNSKeepsServerWhenRestoreFails(t *testing.T) {
	fakeLinux(t, "1")
	if disableDNS("") == nil {
		t.Error("no error")
	}
	for _, p := range []string{dnsUnitPath, dnsBinary(), nmConfPath} {
		if !fileExists(p) {
			t.Errorf("%s was deleted: the computer has no DNS now", p)
		}
	}
}

func TestDisableDNS(t *testing.T) {
	fakeLinux(t, "0")
	if err := disableDNS(""); err != nil {
		t.Fatal(err)
	}
	if fileExists(dnsUnitPath) || fileExists(sysDir) || fileExists(nmConfPath) {
		t.Error("files left behind")
	}
}

func TestEnableDNSRestoresWhenServerFails(t *testing.T) {
	fakeLinux(t, "0")
	home := t.TempDir()
	if os.Geteuid() == 0 {
		os.Chown(home, 1000, 1000) // shoo refuses a folder that belongs to root
	}
	exe := filepath.Join(home, "shoo")
	os.WriteFile(exe, []byte("new"), 0o755)
	if enableDNS(exe, home) == nil {
		t.Error("no error")
	}
	if fileExists(nmConfPath) {
		t.Error("DNS still points at a server that doesn't run")
	}
}
