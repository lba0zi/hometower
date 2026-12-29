// Command hometowerd runs the HomeTower local console.
//
// Two modes exist:
//
//   - demo (the default) runs the in-memory demo engine. It never reads or
//     writes the ledger, never touches the system keyring, never probes a
//     network and never opens an SSH connection.
//   - local runs the real takeover manager against a SQLite ledger outside
//     the repository, the system keyring and automatic local LAN discovery
//     (enabled by default, and startable paused with -discovery=false).
//
// Both modes bind a loopback address only.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/lba0zi/hometower/internal/backup"
	"github.com/lba0zi/hometower/internal/buildinfo"
	"github.com/lba0zi/hometower/internal/control"
	"github.com/lba0zi/hometower/internal/demo"
	"github.com/lba0zi/hometower/internal/discovery"
	"github.com/lba0zi/hometower/internal/executor"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/onboarding"
	"github.com/lba0zi/hometower/internal/ownercheck"
	"github.com/lba0zi/hometower/internal/server"
	"github.com/lba0zi/hometower/internal/sshclient"
	"github.com/lba0zi/hometower/internal/store"
	"github.com/lba0zi/hometower/internal/webui"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "hometowerd: "+err.Error())
		os.Exit(1)
	}
}

func run(argv []string) error {
	if len(argv) > 0 && argv[0] == "maintain" {
		return maintain(argv[1:])
	}
	if len(argv) > 0 && argv[0] == "owner-codes" {
		if len(argv) != 2 {
			return fmt.Errorf("usage: hometowerd owner-codes ABSOLUTE_NEW_DIRECTORY")
		}
		codes, e := ownercheck.Generate(argv[1])
		if e != nil {
			return e
		}
		for _, code := range codes {
			if _, e = fmt.Fprintln(os.Stdout, code); e != nil {
				return e
			}
		}
		return nil
	}
	if len(argv) > 0 && argv[0] == "backup" {
		return backupCommand(argv[1:])
	}
	flags := flag.NewFlagSet("hometowerd", flag.ContinueOnError)
	// Usage and --help go to stdout so a --help call prints something and
	// exits successfully.
	flags.SetOutput(os.Stdout)
	addr := flags.String("addr", envOr("HOMETOWER_ADDR", server.DefaultAddr), "loopback address to bind, for example 127.0.0.1:8080")
	mode := flags.String("mode", "demo", "run mode: demo (in-memory) or local (real takeover)")
	dataDir := flags.String("data-dir", "", "data directory of the local ledger; defaults to XDG_DATA_HOME or the user data directory")
	enableDiscovery := flags.Bool("discovery", true, "automatic local LAN discovery in local mode; use -discovery=false to start paused; always off in demo mode")
	showVersion := flags.Bool("version", false, "print the version and exit")
	if err := flags.Parse(argv); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	discoverySet := false
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "discovery" {
			discoverySet = true
		}
	})
	if *showVersion {
		fmt.Print(buildinfo.Describe("hometowerd"))
		return nil
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	switch *mode {
	case server.ModeDemo:
		if discoverySet && *enableDiscovery {
			return errors.New("discovery is disabled in demo mode: a demo instance never probes a network")
		}
		return runDemo(ctx, *addr, logger)
	case server.ModeLocal:
		return runLocal(ctx, *addr, *dataDir, *enableDiscovery, logger)
	default:
		return fmt.Errorf("unknown mode %q: use --mode demo or --mode local", *mode)
	}
}

func runDemo(ctx context.Context, addr string, logger *slog.Logger) error {
	engine, err := demo.NewEngine()
	if err != nil {
		return err
	}
	assets, err := webui.Assets()
	if err != nil {
		return err
	}
	console, err := server.New(server.Config{
		Addr:     addr,
		Mode:     server.ModeDemo,
		Engine:   engine,
		Keyring:  keyring.Probe(ctx),
		Web:      assets,
		WebBuilt: webui.Built(),
		Logger:   logger,
	})
	if err != nil {
		return err
	}

	fmt.Printf("HomeTower %s demo console on http://%s (loopback only, no network probing, no SSH keys, no external model)\n",
		buildinfo.Version, console.Addr())
	return console.ListenAndServe(ctx)
}

func runLocal(ctx context.Context, addr, dataDir string, enableDiscovery bool, logger *slog.Logger) error {
	if err := sshclient.CheckRoutes(); err != nil {
		return err
	}
	dir, err := store.ResolveDataDir(dataDir)
	if err != nil {
		return err
	}
	if err := store.EnsureDataDir(dir); err != nil {
		return err
	}
	lock, err := backup.Lock(dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	ledger, err := store.OpenInDir(dir)
	if err != nil {
		return err
	}
	defer ledger.Close()
	if value, set := os.LookupEnv("HOMETOWER_AUDIT_DAYS"); set {
		days, e := strconv.Atoi(value)
		if e != nil {
			return errors.New("invalid HOMETOWER_AUDIT_DAYS")
		}
		removed, e := ledger.RetainAudit(days, time.Now())
		if e != nil {
			return e
		}
		logger.Info("audit retention", "days", days, "removed", removed)
	}

	// A missing or locked secure keyring never falls back to a plaintext file:
	// the console still starts, and every real takeover action is refused with
	// an explanation.
	var credentials keyring.Store
	backend, err := keyring.NewDefaultStore(ctx)
	if err != nil {
		credentials = keyring.Unavailable{Reason: err.Error()}
	} else {
		credentials = backend
	}

	service := discovery.NewService(discovery.NewLAN(discovery.DefaultTimeout))
	service.SetEnabled(enableDiscovery)

	var sshDir string
	if home, err := os.UserHomeDir(); err == nil && filepath.IsAbs(home) {
		sshDir = filepath.Join(home, ".ssh")
	}
	manager, err := onboarding.New(onboarding.Config{
		SSHDirectory: sshDir,
		Store:        ledger,
		Keyring:      credentials,
		Discovery:    service,
	})
	if err != nil {
		return err
	}
	// Automatic discovery: one immediate background scan when enabled, then
	// a gentle periodic refresh. Scans are coalesced inside the service, so
	// a manual scan never piles a second scan on top of a running one.
	auto := &discovery.AutoScanner{
		Interval:        discovery.DefaultInterval,
		IntervalUpdates: manager.DiscoveryIntervals(),
		Timeout:         discovery.DefaultTimeout,
		Enabled:         service.Enabled,
		Scan: func(scanCtx context.Context) error {
			_, scanErr := manager.Scan(scanCtx)
			return scanErr
		},
	}
	go auto.Run(ctx)
	// The M2 inspection gate. Building it also performs the restart
	// recovery: every approval left over from a previous process is canceled,
	// so a restart can never execute an approval granted before it.
	gate, err := control.New(control.Config{
		Store:    ledger,
		Keyring:  credentials,
		Executor: executor.New(executor.Options{}),
	})
	if err != nil {
		return err
	}
	assets, err := webui.Assets()
	if err != nil {
		return err
	}
	console, err := server.New(server.Config{
		Addr:       addr,
		Mode:       server.ModeLocal,
		Onboarding: manager,
		Control:    gate,
		Keyring:    credentials.Status(),
		Web:        assets,
		WebBuilt:   webui.Built(),
		Logger:     logger,
	})
	if err != nil {
		return err
	}

	fmt.Printf("HomeTower %s local console on http://%s (loopback only, ledger in %s, discovery %s)\n",
		buildinfo.Version, console.Addr(), dir, enabledLabel(enableDiscovery))
	if status := credentials.Status(); !status.Available {
		fmt.Println("no usable secure system keyring: real takeover is refused until one is available; demo mode still works")
	}
	return console.ListenAndServe(ctx)
}

func enabledLabel(enabled bool) string {
	if enabled {
		return "on"
	}
	return "off"
}

func envOr(key, fallback string) string {
	if value, ok := os.LookupEnv(key); ok && value != "" {
		return value
	}
	return fallback
}
