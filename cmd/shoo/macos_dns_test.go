//go:build darwin

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeMac replaces networksetup and launchctl with scripts, and shoo's system
// folders with temporary ones. Every service uses shoo's DNS and PAC file.
// The returned function lists the settings that were changed.
func fakeMac(t *testing.T, setFails bool) func() string {
	t.Helper()
	dir := t.TempDir()
	calls := filepath.Join(dir, "calls")
	exit := "0"
	if setFails {
		exit = "1"
	}
	tool := func(name, script string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	tool("launchctl", "exit 0\n")
	tool("networksetup", `case "$1" in
-listallnetworkservices) echo "An asterisk (*) denotes that a network service is disabled."; echo Wi-Fi; echo "*Old LAN";;
-getdnsservers) echo 127.0.0.1;;
-getautoproxyurl) echo "URL: http://127.0.0.1:8899/proxy.pac?v=3"; echo "Enabled: Yes";;
-getcurrentlocation) echo Automatic;;
-listlocations) echo Automatic; echo Work;;
-set*) echo "$@" >> "`+calls+`"; exit `+exit+`;;
esac
`)
	t.Setenv("PATH", dir)
	oldAdmin, oldWait, oldPlist, oldSys := isAdmin, waitForDNS, dnsPlistPath, sysDir
	t.Cleanup(func() { isAdmin, waitForDNS, dnsPlistPath, sysDir = oldAdmin, oldWait, oldPlist, oldSys })
	isAdmin = func() bool { return true }
	sysDir = filepath.Join(dir, "sys")
	dnsPlistPath = filepath.Join(dir, "dns.plist")
	os.Mkdir(sysDir, 0o755)
	os.WriteFile(dnsPlistPath, nil, 0o644)
	os.WriteFile(dnsBinary(), nil, 0o755)
	if err := writeBefore(dnsBeforePath(), map[string][]string{"Old LAN": {"9.9.9.9", "1.1.1.1"}}); err != nil {
		t.Fatal(err)
	}
	return func() string {
		b, _ := os.ReadFile(calls)
		return string(b)
	}
}

const dnsRestored = "-setdnsservers Wi-Fi Empty\n-setdnsservers Old LAN 9.9.9.9 1.1.1.1\n"

func TestDisableDNSKeepsServerWhenRestoreFails(t *testing.T) {
	fakeMac(t, true)
	if disableDNS("") == nil {
		t.Error("no error")
	}
	for _, p := range []string{dnsPlistPath, dnsBinary(), dnsBeforePath()} {
		if !fileExists(p) {
			t.Errorf("%s was deleted: the Mac has no DNS now", p)
		}
	}
}

func TestDisableDNS(t *testing.T) {
	changed := fakeMac(t, false)
	if err := disableDNS(""); err != nil {
		t.Fatal(err)
	}
	if changed() != dnsRestored {
		t.Errorf("changed:\n%s", changed())
	}
	if fileExists(dnsPlistPath) || fileExists(sysDir) {
		t.Error("files left behind")
	}
	if l := otherLocations(); len(l) != 1 || l[0] != "Work" {
		t.Errorf("other locations = %v", l)
	}
}

func TestEnableDNSRestoresWhenServerFails(t *testing.T) {
	changed := fakeMac(t, false)
	waitForDNS = func() bool { return false }
	home := t.TempDir()
	exe := filepath.Join(home, "shoo")
	os.WriteFile(exe, []byte("new"), 0o755)
	if enableDNS(exe, home) == nil {
		t.Error("no error")
	}
	if changed() != dnsRestored {
		t.Errorf("changed:\n%s", changed())
	}
}

// `enable -force` replaced a work PAC file on one service: it comes back.
func TestDisableRestoresPAC(t *testing.T) {
	changed := fakeMac(t, false)
	if err := writeBefore(pacBeforePath(), map[string][]string{"Wi-Fi": {"http://corp.example/wpad.dat"}}); err != nil {
		t.Fatal(err)
	}
	if err := disable(""); err != nil {
		t.Fatal(err)
	}
	if want := "-setautoproxyurl Wi-Fi http://corp.example/wpad.dat\n-setautoproxystate Old LAN off\n"; changed() != want {
		t.Errorf("changed:\n%s", changed())
	}
	if fileExists(pacBeforePath()) {
		t.Error("saved setting left behind")
	}
}

func TestEnableForceSavesPAC(t *testing.T) {
	fakeMac(t, false)
	tool := filepath.Join(os.Getenv("PATH"), "networksetup")
	b, _ := os.ReadFile(tool)
	os.WriteFile(tool, []byte(strings.Replace(string(b), "http://127.0.0.1:8899/proxy.pac?v=3", "http://corp.example/wpad.dat", 1)), 0o755)
	if err := enable(pacURLFor(defaultAddr), true); err != nil {
		t.Fatal(err)
	}
	if got := readBefore(pacBeforePath())["Wi-Fi"]; len(got) != 1 || got[0] != "http://corp.example/wpad.dat" {
		t.Errorf("saved %v", got)
	}
}

func TestOtherAccountsNote(t *testing.T) {
	homes := t.TempDir()
	t.Setenv("HOME", filepath.Join(homes, "me"))
	for _, d := range []string{"me", "Shared", ".hidden"} {
		os.Mkdir(filepath.Join(homes, d), 0o755)
	}
	if n := otherAccountsNote(homes); n != "" {
		t.Errorf("only one account, got %q", n)
	}
	os.Mkdir(filepath.Join(homes, "someone"), 0o755)
	if otherAccountsNote(homes) == "" {
		t.Error("no note about the other account")
	}
}
