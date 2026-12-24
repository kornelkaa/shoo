// Command shoo removes ads in Safari on macOS and in browsers on Linux and
// Windows. A local proxy (internal/proxy) decrypts websites, answers requests
// to ad domains itself, and hides the boxes ads leave behind with EasyList's element-hiding rules (internal/cosmetic). A local
// DNS server (internal/dnsblock) also blocks ad domains for everything that
// doesn't go through the proxy.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"shoo/internal/certs"
	"shoo/internal/cosmetic"
	"shoo/internal/local"
	"shoo/internal/netfilter"
	"shoo/internal/proxy"
	"shoo/internal/sites"
	"shoo/internal/stats"
)

const defaultAddr = "127.0.0.1:8899"

// pacVersion is part of the PAC file's address. Systems keep using a PAC
// file they already downloaded until its address changes, so this goes up
// whenever the PAC file's routing changes (3: YouTube goes direct).
const pacVersion = "3"

// pacURLFor is the address of the PAC file served by the proxy at addr.
func pacURLFor(addr string) string { return "http://" + addr + "/proxy.pac?v=" + pacVersion }

// version is set at build time: -ldflags "-X main.version=0.1.0".
var version = "dev"

var usage = `shoo - block ads on ` + osName + `

Usage:
  shoo setup [-yes]         set up shoo: asks a few questions, then your password
                               (-yes: no questions, use the saved or default choices)
  shoo uninstall [-purge]   turn everything off (-purge: also delete settings and lists)
  shoo status               show what's set up
  shoo stats                charts of what was blocked (today, 24 hours, 30 days)
  shoo start / stop         start or stop the background service

  shoo block DOMAIN         always block a domain on other websites
  shoo allow DOMAIN         never block a domain (if a site breaks)
  shoo skip DOMAIN          never decrypt a site: no ad hiding there, nothing
                               changed (if a site or app breaks)
  shoo update-lists [-level strict|balanced|max]
                               download ad-domain lists now (also refreshed weekly)
                               (balanced if sites break; max = most blocking;
                               without -level: the level you use now)
  shoo version

Individual steps (setup does these for you):
  shoo init-ca [-force]     create this ` + computerName + `'s certificate
  shoo trust                trust the certificate (asks for your password)
  shoo run                  start the proxy
` + usageSteps + `  shoo untrust              remove the certificate from the ` + certStore + `

All commands accept -addr (default: the address setup chose, or ` + defaultAddr + `).
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	addr := fs.String("addr", "", "proxy listen address (loopback only; default: the one setup chose)")
	force := fs.Bool("force", false, "init-ca: replace existing CA; enable: replace another PAC setting")
	sitesOn := fs.Bool("sites", true, "internal: background services from older versions pass -sites=false")
	level := fs.String("level", "", "update-lists: strict, balanced or max (default: the level you use now)")
	listURLs := fs.String("url", "", "update-lists: comma-separated list URLs (instead of -level)")
	purge := fs.Bool("purge", false, "uninstall: also delete settings, lists and the log")
	yes := fs.Bool("yes", false, "setup: don't ask questions")
	dnsOn := fs.Bool("dns", false, "enable: also turn on the ad-blocking DNS service")
	dataFlag := fs.String("data", "", "enable -dns, dns: shoo's data folder")
	logFlag := fs.String("log", "", "run: write the log to this file")
	consolePID := fs.Int("console", 0, "internal: print in this process's terminal")
	fs.Parse(os.Args[2:])
	attachConsole(*consolePID)

	// The DNS system service runs without $HOME, so -data comes first. It
	// finds its folders by itself (see dnsMain).
	dir := *dataFlag
	var err error
	if dir == "" && cmd != "dns" {
		if dir, err = dataDir(); err != nil {
			log.Fatal(err)
		}
	}

	// Each user's proxy has its own port (see chooseAddr), saved by setup.
	addrGiven := *addr != ""
	if !addrGiven && dir != "" {
		*addr = loadSettings(dir).Addr
	}
	if *addr == "" {
		*addr = defaultAddr
	}
	if err := local.RequireLoopback(*addr); err != nil {
		log.Fatal(err)
	}
	pacURL := pacURLFor(*addr)

	switch cmd {
	case "setup":
		err = setup(dir, *addr, addrGiven, *yes)
	case "start":
		if err = loadAgent(); err == nil {
			if !proxyAnswers(pacURL) {
				if err = startAgent(); err == nil {
					logFile, _ := logPath()
					err = waitForProxy(pacURL, logFile)
				}
			}
			if err == nil {
				fmt.Println("shoo is running.")
			}
		}
	case "stop":
		stopAgent()
		fmt.Println(stopNote)
	case "uninstall":
		err = uninstall(dir, *addr, pacURL, *purge)
	case "version", "-version", "--version":
		fmt.Println("shoo", version)
	case "init-ca":
		err = certs.Generate(dir, *force, neverDecrypt(dir))
		if err == nil {
			fmt.Printf("Created %s\nNext: shoo trust\n", filepath.Join(dir, certs.CertFile))
		}
	case "trust":
		err = trust(dir)
		if err == nil {
			fmt.Println("Certificate trusted.")
		}
	case "untrust":
		err = untrust(dir)
		if err == nil {
			fmt.Println("Certificate removed from the " + certStore + ".")
		}
	case "enable":
		err = cmdEnable(dir, pacURL, *force, *dnsOn)
	case "disable":
		err = cmdDisable(dir, pacURL)
	case "enable-dns":
		var exe string
		if exe, err = os.Executable(); err == nil {
			err = enableDNS(exe, dir)
		}
	case "remove-program": // internal: uninstall's admin step
		err = removeProgram(dir, *dnsOn, *consolePID)
	case "disable-dns":
		err = disableDNS(dir)
	case "dns":
		err = dnsMain(dir)
	case "status":
		status(dir, *addr, pacURL)
	case "stats":
		err = showStats(dir, *addr)
	case "update-lists":
		err = updateLists(dir, *level, *listURLs)
	case "block", "allow", "skip":
		err = addDomain(dir, cmd, fs.Arg(0))
	case "run":
		var out io.Writer = os.Stderr
		if *logFlag != "" {
			f, ferr := openLog(*logFlag)
			if ferr != nil {
				log.Fatal(ferr)
			}
			defer f.Close()
			out = f
			// The background service has no terminal: a fatal error (port
			// in use, certificate missing) must reach the log too.
			log.SetOutput(f)
		}
		if !*sitesOn {
			idle(out)
		}
		err = runProxy(dir, *addr, out)
	default:
		var ok bool
		if ok, err = platformCommand(cmd, dir); !ok {
			fmt.Fprint(os.Stderr, usage)
			os.Exit(2)
		}
	}
	if err != nil {
		log.Fatal(err)
	}
}

// updateLists is `shoo update-lists`. A level given here is saved, so the
// weekly refresh keeps it.
func updateLists(dir, level, urls string) error {
	from := listSources(dir)
	if urls != "" {
		from = strings.Split(urls, ",")
	} else if level != "" {
		s := loadSettings(dir)
		s.Sites = level
		if err := s.valid(); err != nil {
			return err
		}
		if err := saveSettings(dir, s); err != nil {
			return err
		}
		from = sites.Levels[level]
	}
	n, err := sites.Update(context.Background(), dir, from)
	if err != nil {
		return err
	}
	fmt.Printf("Saved %d ad domains.\n", n)
	n, failed, err := cosmetic.Update(context.Background(), dir)
	if err != nil {
		return err
	}
	for _, f := range failed {
		fmt.Printf("Could not download %s\n", f)
	}
	nr, err := netfilter.Load(dir, cosmetic.ListFile)
	if err != nil {
		return err
	}
	fmt.Printf("Saved %d element-hiding rules and %d URL rules. A running proxy picks them up within a minute.\n", n, nr.Len())
	return nil
}

func addDomain(dir, cmd, arg string) error {
	d, err := sites.ValidateDomain(arg)
	if err != nil {
		return err
	}
	if sites.Untouched(d) {
		return fmt.Errorf("%s is part of YouTube, which shoo leaves alone: there is nothing to change", d)
	}
	file := sites.BlockFile
	switch cmd {
	case "allow":
		file = sites.AllowFile
	case "skip":
		file = sites.SkipFile
	}
	if err := sites.AddDomain(dir, file, d); err != nil {
		return err
	}
	fmt.Printf("Added %s to %s. A running proxy picks it up within a minute; %s.\n", d, file, reopenBrief)
	return nil
}

// maxLogBytes: a log bigger than this when shoo starts is moved to
// <log>.old (replacing the previous one), so it can't grow without end.
const maxLogBytes = 10 << 20

// openLog opens the log for appending. A crash report goes there too: shoo runs
// without a terminal on Windows, and it would otherwise be lost.
func openLog(path string) (*os.File, error) {
	if fi, err := os.Stat(path); err == nil && fi.Size() > maxLogBytes {
		os.Rename(path, path+".old")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	if err := debug.SetCrashOutput(f, debug.CrashOptions{}); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// idle replaces the proxy for someone who had chosen to block ads on YouTube
// only, which shoo no longer does: they didn't agree to more. It doesn't
// return, because the system would start shoo again and again.
func idle(out io.Writer) {
	log.New(out, "shoo: ", log.LstdFlags).Printf("doing nothing: shoo no longer blocks YouTube ads, and blocking on other websites is off. Run `shoo setup` to turn it on, or `shoo uninstall`")
	for {
		time.Sleep(time.Hour)
	}
}

func runProxy(dir, addr string, out io.Writer) error {
	ca, err := certs.Load(dir)
	if err != nil {
		return err
	}
	logger := log.New(out, "shoo: ", log.LstdFlags)
	if r := certs.ReplaceReason(ca.Cert, sites.Exclusions()); r != "" {
		logger.Printf("the certificate should be replaced (%s): run `shoo setup`", r)
	}
	list, err := sites.Load(dir)
	if err != nil {
		return err
	}
	if list.Len() == 0 {
		logger.Printf("no ad-domain list yet: run `shoo update-lists`")
	}
	rules, err := cosmetic.Load(dir)
	if err != nil {
		return err
	}
	netRules, err := netfilter.Load(dir, cosmetic.ListFile)
	if err != nil {
		return err
	}
	rec := stats.Open(filepath.Join(dir, stats.ProxyFile), logger)
	go rec.Run(30 * time.Second)
	saveOnExit(rec)

	p := proxy.New(ca, logger)
	h := sites.NewHandler(p, addr, list, logger)
	h.Stats = rec
	urlRules := netfilter.NewEngine(netRules)
	p.Blocked = h.Blocked
	p.Decrypt = h.Decrypt
	p.Cosmetic = cosmetic.NewEngine(rules)
	p.Filter = func(r *http.Request, scheme, host string) bool {
		if h.Exempt(hostOnly(host)) {
			return false
		}
		req := netfilter.FromHTTP(r, scheme, host)
		if urlRules.Match(req) == "" {
			return false
		}
		h.CountBlocked(urlKind(req.Type), req.Host)
		return true
	}
	go h.Watch(dir, 30*time.Second)
	go sites.AutoUpdate(context.Background(), dir, 7*24*time.Hour, func() []string { return listSources(dir) }, logger)
	// The filter lists file has both kinds of rules.
	go sites.WatchFiles([]string{filepath.Join(dir, cosmetic.ListFile)}, 30*time.Second, func() {
		r, err := cosmetic.Load(dir)
		if err != nil {
			logger.Printf("loading element-hiding rules: %v", err)
			return
		}
		nr, err := netfilter.Load(dir, cosmetic.ListFile)
		if err != nil {
			logger.Printf("loading URL rules: %v", err)
			return
		}
		p.Cosmetic.SetRules(r)
		urlRules.SetRules(nr)
		logger.Printf("filter lists loaded: %d element-hiding rules, %d URL rules", r.Len(), nr.Len())
	})
	go cosmetic.AutoUpdate(context.Background(), dir, 7*24*time.Hour, logger)
	logger.Printf("blocking %d ad domains and %d URL rules, hiding ad boxes with %d rules", list.Len(), netRules.Len(), rules.Len())
	srv := &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 30 * time.Second,
		ErrorLog:          logger,
	}
	notePID(dir)
	logger.Printf("shoo %s listening on %s (PAC file: http://%s/proxy.pac)", version, addr, addr)
	return srv.ListenAndServe()
}

// urlKind is the stats kind of a request blocked by URL.
func urlKind(typ string) string {
	switch typ {
	case "script":
		return stats.Script
	case "image", "ping":
		return stats.Image
	}
	return stats.Other
}

// saveOnExit saves the stats when the process is stopped (launchd and
// systemd send SIGTERM), then exits.
func saveOnExit(recs ...*stats.Recorder) {
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-c
		for _, rec := range recs {
			rec.Save()
		}
		os.Exit(0)
	}()
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

// neverDecrypt is the built-in never-decrypt list plus the user's own
// (`shoo skip`). A new CA can't sign for any of them.
func neverDecrypt(dir string) []string {
	if l, err := sites.Load(dir); err == nil {
		return l.SkipDomains()
	}
	return sites.Exclusions()
}

// dataDir is shoo's folder in dataBase. Under sudo it is only used by commands
// that don't need it (enable/disable).
func dataDir() (string, error) {
	base, err := dataBase()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, "shoo")
	// shoo used to be called ytblock: move its settings, lists and
	// certificate over, so the trusted certificate keeps working.
	old := filepath.Join(base, "ytblock")
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		if _, err := os.Stat(old); err == nil {
			if err := os.Rename(old, dir); err != nil {
				return "", fmt.Errorf("moving %s to %s: %w", old, dir, err)
			}
		}
	}
	return dir, nil
}
