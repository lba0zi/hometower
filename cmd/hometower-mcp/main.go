// Command hometower-mcp runs the HomeTower MCP stdio adapter.
//
// Two modes exist:
//
//   - demo (the default) evaluates every call in the in-memory demo engine
//     under one preset demo identity. It never touches a ledger, a keyring or
//     a network.
//   - local forwards every call to the loopback console over a client
//     credential. The console decides everything; this adapter holds no
//     privilege of its own.
//
// Demo mode exposes exactly the four fixed read-only tools. Local mode adds
// the three opt-in onboarding co-pilot tools whose per-client permissions are
// off by default. There is no management method on this channel in either
// mode.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/lba0zi/hometower/internal/agentclient"
	"github.com/lba0zi/hometower/internal/buildinfo"
	"github.com/lba0zi/hometower/internal/demo"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/mcp"
)

// DefaultServer is the loopback console the local mode talks to.
const DefaultServer = "http://127.0.0.1:8080"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "hometower-mcp: "+err.Error())
		os.Exit(1)
	}
}

func run(argv []string) error {
	flags := flag.NewFlagSet("hometower-mcp", flag.ContinueOnError)
	// Usage and --help go to stdout so `hometower-mcp --help` prints something
	// and exits successfully.
	flags.SetOutput(os.Stdout)
	mode := flags.String("mode", "demo", "run mode: demo (in-memory) or local (loopback console over a client credential)")
	client := flags.String("client", envOr("HOMETOWER_MCP_CLIENT", string(domain.ClientA)), "demo client identity: client-a or client-b")
	server := flags.String("server", envOr("HOMETOWER_SERVER", DefaultServer), "loopback console address used in local mode")
	tokenFile := flags.String("token-file", "", "file holding the client token used in local mode; the HOMETOWER_CLIENT_TOKEN environment variable is the alternative")
	keyringClient := flags.String("keyring-client", "", "local connection ID from the HomeTower console (uses this user's system keyring)")
	showVersion := flags.Bool("version", false, "print the version and exit")
	if err := flags.Parse(argv); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if *showVersion {
		fmt.Print(buildinfo.Describe("hometower-mcp"))
		return nil
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	useKeyring := false
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "keyring-client" {
			useKeyring = true
		}
	})
	if useKeyring && (*mode != "local" || !agentclient.IsDefault(*keyringClient) || *tokenFile != "") {
		return errors.New("a keyring connection needs local mode, a valid connection ID and no token file")
	}

	switch *mode {
	case "demo":
		identity := domain.ClientID(*client)
		if !identity.Known() {
			return fmt.Errorf("unknown demo client %q: use client-a or client-b", *client)
		}
		engine, err := demo.NewEngine()
		if err != nil {
			return err
		}
		return mcp.New(engine, identity).Serve(ctx, os.Stdin, os.Stdout)
	case "local":
		var token string
		var err error
		if useKeyring {
			token, err = keyringToken(ctx, *keyringClient, *server)
		} else {
			token, err = resolveToken(*tokenFile)
		}
		if err != nil {
			return err
		}
		// The address is validated before anything is sent: the adapter
		// refuses to talk to anything but a loopback console.
		backend, err := agentclient.New(*server, token)
		if err != nil {
			return err
		}
		return mcp.NewLocal(backend).Serve(ctx, os.Stdin, os.Stdout)
	default:
		return fmt.Errorf("unknown mode %q: use --mode demo or --mode local", *mode)
	}
}

func keyringToken(ctx context.Context, id, server string) (string, error) {
	if _, err := agentclient.ValidateServerURL(server); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	keys, err := keyring.NewDefaultStore(ctx)
	if err != nil {
		return "", errors.New("unlock the system keyring for the same user running HomeTower")
	}
	token, err := agentclient.ReadCredential(ctx, keys, id, server)
	if err != nil {
		return "", errors.New("could not load the MCP connection; unlock the keyring and check the local HomeTower configuration")
	}
	return token, nil
}

// resolveToken reads the client token from a file or from the environment.
//
// There is deliberately no --token flag: a token on the command line would
// be visible in the process list of the machine.
func resolveToken(path string) (string, error) {
	if trimmed := strings.TrimSpace(path); trimmed != "" {
		data, err := os.ReadFile(trimmed)
		if err != nil {
			return "", fmt.Errorf("the token file could not be read: %w", err)
		}
		token := strings.TrimSpace(string(data))
		if token == "" {
			return "", errors.New("the token file is empty")
		}
		return token, nil
	}
	if token := strings.TrimSpace(os.Getenv("HOMETOWER_CLIENT_TOKEN")); token != "" {
		return token, nil
	}
	return "", errors.New("local mode needs a client token: pass --token-file or set HOMETOWER_CLIENT_TOKEN")
}

func envOr(key, fallback string) string {
	if value, ok := os.LookupEnv(key); ok && value != "" {
		return value
	}
	return fallback
}
