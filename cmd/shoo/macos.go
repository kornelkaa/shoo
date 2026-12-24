//go:build darwin

package main

// macOS system integration: Keychain trust and network proxy settings.

import (
	"crypto/sha1"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"shoo/internal/certs"
)

const (
	osName       = "macOS"
	computerName = "Mac"
	reopenHint   = "Quit Safari (⌘Q) and open it again."
	reopenBrief  = "reopen Safari if it doesn't"
	trustPrompt  = "macOS will ask for your password"
	stopNote     = "shoo is stopped until `shoo start` (or your next login, if it starts at login).\nMeanwhile some ads show again. Ad domains stay blocked (DNS keeps running)."
	certStore    = "keychain"
)

const usageSteps = `  sudo shoo enable [-force] [-dns -data DIR]
                            turn shoo on in macOS network settings
                               (-dns: also install the ad-blocking DNS service
                               for the shoo folder DIR and use it as DNS)
  sudo shoo disable         turn shoo off in macOS network settings (also DNS)
  sudo shoo disable-dns     only remove the DNS service and restore DNS
`

func loginKeychain() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library", "Keychains", "login.keychain-db"), nil
}

// trust adds the CA to the user's login keychain as a trusted root.
// macOS shows a password prompt. Safari and Chrome read this trust setting.
func trust(dir string) error {
	if os.Geteuid() == 0 {
		return errors.New("run `shoo trust` without sudo, so the certificate goes into your own keychain")
	}
	kc, err := loginKeychain()
	if err != nil {
		return err
	}
	return run("security", "add-trusted-cert", "-r", "trustRoot", "-p", "ssl", "-k", kc, filepath.Join(dir, certs.CertFile))
}

// untrust removes the trust setting and the certificate from the keychain.
func untrust(dir string) error {
	certPath := filepath.Join(dir, certs.CertFile)
	b, err := os.ReadFile(certPath)
	if err != nil {
		return err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return errors.New("certificate file is not valid PEM")
	}
	kc, err := loginKeychain()
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	// Both fail when there is nothing to remove, which is fine. When the
	// user cancels, the certificate is still there.
	if out, err := exec.Command("security", "remove-trusted-cert", certPath).CombinedOutput(); err != nil && !strings.Contains(string(out), "could not be found") {
		if left, _ := exec.Command("security", "dump-trust-settings").Output(); strings.Contains(string(left), cert.Subject.CommonName) {
			return fmt.Errorf("the certificate is still trusted: %s", strings.TrimSpace(string(out)))
		}
	}
	hash := fmt.Sprintf("%X", sha1.Sum(block.Bytes))
	if out, err := exec.Command("security", "delete-certificate", "-Z", hash, kc).CombinedOutput(); err != nil {
		if left, _ := exec.Command("security", "find-certificate", "-a", "-Z", kc).Output(); strings.Contains(string(left), hash) {
			return fmt.Errorf("the certificate is still in the keychain: %s", strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// isTrusted asks macOS (the same check Safari uses) whether a
// certificate signed by our CA would be accepted.
func isTrusted(dir string) (bool, error) {
	ca, err := certs.Load(dir)
	if err != nil {
		return false, err
	}
	leaf, err := ca.LeafFor(trustTestHost)
	if err != nil {
		return false, err
	}
	f, err := os.CreateTemp("", "shoo-leaf-*.pem")
	if err != nil {
		return false, err
	}
	defer os.Remove(f.Name())
	pem.Encode(f, &pem.Block{Type: "CERTIFICATE", Bytes: leaf.Certificate[0]})
	f.Close()
	// The exit code is the answer; macOS prints Certificate Transparency
	// notes even on success, so the output can't be used.
	err = exec.Command("security", "verify-cert", "-c", f.Name(), "-p", "ssl", "-s", trustTestHost, "-q").Run()
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return false, nil
	}
	return err == nil, err
}

// trustNotes adds details to the certificate part of `shoo status`.
func trustNotes(string) []string { return nil }

// networkServices lists network services (Wi-Fi, Ethernet, ...). all includes
// the ones that are switched off, which keep their settings.
func networkServices(all bool) ([]string, error) {
	out, err := exec.Command("networksetup", "-listallnetworkservices").Output()
	if err != nil {
		return nil, err
	}
	var svcs []string
	for i, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		l, off := strings.CutPrefix(strings.TrimSpace(l), "*")
		if i == 0 || l == "" || off && !all { // the first line is a header
			continue
		}
		svcs = append(svcs, l)
	}
	return svcs, nil
}

func autoProxy(svc string) (url string, enabled bool) {
	out, _ := exec.Command("networksetup", "-getautoproxyurl", svc).Output()
	for _, l := range strings.Split(string(out), "\n") {
		if v, ok := strings.CutPrefix(l, "URL: "); ok {
			url = strings.TrimSpace(v)
		}
		if v, ok := strings.CutPrefix(l, "Enabled: "); ok {
			enabled = strings.TrimSpace(v) == "Yes"
		}
	}
	return url, enabled
}

// enabledEverywhere reports whether every network service already uses
// pacURL, so the sudo step can be skipped.
func enabledEverywhere(pacURL string) bool {
	svcs, err := networkServices(false)
	if err != nil || len(svcs) == 0 {
		return false
	}
	for _, svc := range svcs {
		if cur, on := autoProxy(svc); !on || cur != pacURL {
			return false
		}
	}
	return true
}

// pacBeforePath keeps the PAC addresses `enable -force` replaced.
func pacBeforePath() string { return filepath.Join(sysDir, "proxy-before.json") }

// enable points every network service at our PAC file. It won't replace a
// different PAC file the user already has, unless force is set.
func enable(pacURL string, force bool) error {
	if !isAdmin() {
		return errors.New("changing network settings needs admin rights: run `sudo shoo enable`")
	}
	svcs, err := networkServices(false)
	if err != nil {
		return err
	}
	before := readBefore(pacBeforePath())
	for _, svc := range svcs {
		cur, on := autoProxy(svc)
		if on && !isShooPAC(cur) && !force {
			fmt.Printf("  %-24s skipped: already uses %s (use -force to replace)\n", svc, cur)
			continue
		}
		if !on {
			delete(before, svc)
		} else if !isShooPAC(cur) {
			before[svc] = []string{cur}
		}
		if err := writeBefore(pacBeforePath(), before); err != nil {
			return fmt.Errorf("saving the proxy settings: %w", err)
		}
		if err := run("networksetup", "-setautoproxyurl", svc, pacURL); err != nil {
			return fmt.Errorf("%s: %w", svc, err)
		}
		if err := run("networksetup", "-setautoproxystate", svc, "on"); err != nil {
			return fmt.Errorf("%s: %w", svc, err)
		}
		fmt.Printf("  %-24s on\n", svc)
	}
	return nil
}

// disable puts the PAC setting back, only where it's ours.
func disable(pacURL string) error {
	if !isAdmin() {
		return errors.New("changing network settings needs admin rights: run `sudo shoo disable`")
	}
	svcs, err := networkServices(true)
	if err != nil {
		return err
	}
	before := readBefore(pacBeforePath())
	var failed []error
	for _, svc := range svcs {
		cur, on := autoProxy(svc)
		if !on || !isShooPAC(cur) {
			continue
		}
		// Setting an address also turns it on.
		args, now := []string{"-setautoproxystate", svc, "off"}, "off"
		if old := before[svc]; len(old) > 0 {
			args, now = []string{"-setautoproxyurl", svc, old[0]}, "back to "+old[0]
		}
		if err := run("networksetup", args...); err != nil {
			failed = append(failed, fmt.Errorf("%s: %w", svc, err))
			continue
		}
		delete(before, svc)
		fmt.Printf("  %-24s %s\n", svc, now)
	}
	if len(failed) > 0 {
		return errors.Join(failed...)
	}
	return writeBefore(pacBeforePath(), nil)
}

// cmdEnable is `sudo shoo enable [-force] [-dns -data DIR]`.
func cmdEnable(dir, pacURL string, force, dnsOn bool) error {
	if err := enable(pacURL, force); err != nil || !dnsOn {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return enableDNS(exe, dir)
}

// cmdDisable is `sudo shoo disable`: the proxy setting and DNS.
func cmdDisable(dir, pacURL string) error {
	err := disable(pacURL)
	if dnsErr := disableDNS(dir); err == nil {
		err = dnsErr
	}
	return err
}

// platformCommand runs commands only this system has.
func platformCommand(string, string) (bool, error) { return false, nil }

// applyNetwork is setup's last step: the PAC setting on every network
// service and the DNS service. One sudo prompt.
func applyNetwork(exe, dir, addr, pacURL string) error {
	needPAC := !enabledEverywhere(pacURL)
	if !needPAC && dnsInstalledFrom(exe) && dnsEverywhere() && dnsAnswers() {
		fmt.Println("  already on")
		return nil
	}
	fmt.Println("  changing network settings needs your password (sudo)")
	if !ownedByRoot(exe) {
		fmt.Printf("  note: %s can be changed without a password; installing with install.sh\n"+
			"  makes it admin-owned, so nothing can swap it before it runs with sudo\n", exe)
	}
	if err := sudoRun(exe, "enable", "-addr", addr, "-dns", "-data", dir); err != nil {
		return fmt.Errorf("turning on the network settings: %w", err)
	}
	if note := otherAccountsNote("/Users"); note != "" {
		fmt.Println(note)
	}
	return nil
}

// otherAccountsNote warns when other people have accounts on this Mac: the
// proxy setting is for the whole Mac, but only this user trusts the
// certificate. homes is the folder with everyone's home folder.
func otherAccountsNote(homes string) string {
	mine, _ := os.UserHomeDir()
	entries, _ := os.ReadDir(homes)
	for _, e := range entries {
		n := e.Name()
		if !e.IsDir() || strings.HasPrefix(n, ".") || n == "Shared" || n == "Guest" || n == "Deleted Users" || filepath.Join(homes, n) == mine {
			continue
		}
		return "• Other people have accounts on this Mac. While shoo runs, their browsers\n" +
			"  show certificate errors. Before they use the Mac, log out (switching\n" +
			"  users isn't enough) or run `shoo stop`."
	}
	return ""
}

// turnOffNetwork is uninstall's network step.
func turnOffNetwork(exe, dir, addr, pacURL string) error {
	if err := sudoRun(exe, "disable", "-addr", addr); err != nil {
		return errors.New("run `sudo shoo disable`")
	}
	// sudo remembers the password for a few minutes: this doesn't ask again.
	if err := sudoRun(exe, "remove-program", "-data", dir); err != nil {
		return fmt.Errorf("removing %s: %w", exe, err)
	}
	return nil
}

// removeProgram (root) deletes the shoo command install.sh put in place,
// unless someone else on this Mac has shoo set up. A copy that isn't
// root-owned (built from source) or belongs to Homebrew is left alone.
func removeProgram(dir string, _ bool, _ int) error {
	if os.Geteuid() != 0 {
		return errors.New("needs admin rights: run `shoo uninstall`")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return err
	}
	if filepath.Base(exe) != "shoo" || strings.Contains(exe, "/Cellar/") || !ownedByRoot(exe) {
		fmt.Printf("  %s wasn't installed by install.sh: left in place\n", exe)
		return nil
	}
	homes, _ := filepath.Glob("/Users/*/Library/Application Support/shoo/" + certs.CertFile)
	for _, ca := range homes {
		if filepath.Clean(filepath.Dir(ca)) != filepath.Clean(dir) {
			fmt.Println("  shoo stays installed: other people on this Mac use it")
			return nil
		}
	}
	if err := os.Remove(exe); err != nil {
		return err
	}
	fmt.Printf("  removed %s\n", exe)
	return nil
}

// networkStatus is the last part of `shoo status`: each network service's
// proxy and DNS setting.
func networkStatus(pacURL string) {
	fmt.Println("Network services:")
	svcs, _ := networkServices(false)
	for _, svc := range svcs {
		cur, on := autoProxy(svc)
		line := pacLine(cur, on, pacURL)
		if usesShooDNS(svc) {
			line += ", DNS shoo"
		} else {
			line += ", DNS not shoo"
		}
		fmt.Printf("  %-24s %s\n", svc, line)
	}
}

// permissionsText is the password summary setup shows before it starts.
func permissionsText(trusted bool) string {
	certLine := "• macOS asks for your password once, to trust shoo's certificate.\n" +
		"  With it shoo decrypts websites on this Mac to remove ads and hide ad\n" +
		"  boxes. Banks, logins, payments and Apple services are never\n" +
		"  decrypted, and the certificate can't be used for them. The key\n" +
		"  never leaves your Mac."
	if trusted {
		certLine = "• The certificate is already trusted: no password needed for it\n" +
			"  (unless it's old or expires soon: then it's replaced, which asks once)."
	}
	text := certLine + "\n" +
		"• Terminal asks for your password (sudo) once, to point macOS's network\n" +
		"  settings at shoo: websites go through its proxy, and its DNS service\n" +
		"  answers ad domains with a dead address.\n" +
		"• Running in the background needs no password."
	if note := otherAccountsNote("/Users"); note != "" {
		text += "\n" + note
	}
	return text
}
