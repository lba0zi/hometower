package onboarding

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/sshclient"
	"golang.org/x/crypto/ssh"
)

var profileName = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}$`)
var errProfile = errors.New("local SSH profile is unavailable")

// Only direct, literal Host entries are eligible. This is deliberately a
// small reader, never ssh -G: Match exec, Include and shell expansion must
// not run when someone opens the wizard. No paths come from the browser.
func matchingProfiles(config []byte, d domain.OnboardDevice) map[string]string {
	out := map[string]string{}
	seen := map[string]bool{}
	var name, user, host, key string
	var port int
	var invalid bool
	fields := map[string]bool{}
	flush := func() {
		if name == "" {
			return
		}
		if seen[name] {
			delete(out, name)
			return
		}
		seen[name] = true
		if invalid || !profileName.MatchString(name) || user != d.Username || host != d.Address || port != d.Port || !profileName.MatchString(key) || key == "config" || key == "known_hosts" || strings.HasSuffix(key, ".pub") {
			return
		}
		out[name] = key
	}
	for _, line := range strings.Split(string(config), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		parts := strings.Fields(trimmed)
		directive := strings.ToLower(parts[0])
		if strings.Contains(directive, "=") || directive == "match" || directive == "include" {
			return nil
		}
		if directive == "host" {
			flush()
			if len(parts) != 2 || strings.ContainsAny(parts[1], "*?!") {
				return nil
			}
			name, user, host, key = parts[1], "", "", ""
			port, invalid, fields = 22, false, map[string]bool{}
			continue
		}
		if name == "" {
			return nil
		}
		if len(parts) != 2 || fields[directive] {
			invalid = true
			continue
		}
		fields[directive] = true
		value := parts[1]
		switch directive {
		case "hostname":
			host = value
		case "user":
			user = value
		case "port":
			port, _ = strconv.Atoi(value)
		case "identityfile":
			if strings.HasPrefix(value, "~/.ssh/") {
				key = strings.TrimPrefix(value, "~/.ssh/")
			}
		case "stricthostkeychecking", "identitiesonly", "serveraliveinterval", "serveralivecountmax", "addkeystoagent":
			// Never inherit these options. The HomeTower pin is mandatory.
		default:
			invalid = true
		}
	}
	flush()
	return out
}

func profileFile(root *os.Root, name string, private bool) ([]byte, error) {
	const limit = 1 << 20
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errProfile
	}
	mask := os.FileMode(0022)
	if private {
		mask = 0077
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&mask != 0 {
		return nil, errProfile
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, errProfile
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) {
		return nil, errProfile
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(b) > limit {
		zeroBytes(b)
		return nil, errProfile
	}
	return b, nil
}

// An independently confirmed pin must also occur under the exact target
// address in known_hosts. Never grant trust from an alias or a wildcard.
func matchesKnownHost(raw []byte, d domain.OnboardDevice) bool {
	address := d.Address
	if d.Port != 22 {
		address = "[" + address + "]:" + strconv.Itoa(d.Port)
	}
	found := false
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		marker, hosts, key, _, _, err := ssh.ParseKnownHosts([]byte(line))
		if err != nil {
			return false
		}
		h := sshclient.HostKeyOf(key)
		if marker == "revoked" && h.Fingerprint == d.HostKeyFingerprint {
			return false
		}
		if marker != "" || !slices.Contains(hosts, address) || h.Algorithm != d.HostKeyAlgorithm {
			continue
		}
		if h.Fingerprint != d.HostKeyFingerprint {
			return false
		}
		found = true
	}
	return found
}

// Listing never opens an identity file. The chosen signer is loaded for
// one pinned handshake only, never placed in the ledger or device keyring.
func (m *Manager) profiles(d domain.OnboardDevice, selected string) ([]string, ssh.Signer, error) {
	names := []string{}
	if m.sshDirectory == "" || d.Adoption != domain.AdoptionPairable || d.Paused || !d.Bound() || deviceProtocol(d) != domain.ProtocolSSH || d.SSHProfile != "" {
		return names, nil, errProfile
	}
	info, err := os.Lstat(m.sshDirectory)
	if err != nil || !info.IsDir() || (runtime.GOOS != "windows" && info.Mode().Perm()&0022 != 0) {
		return names, nil, errProfile
	}
	root, err := os.OpenRoot(m.sshDirectory)
	if err != nil {
		return names, nil, errProfile
	}
	defer root.Close()
	config, err := profileFile(root, "config", false)
	if err != nil {
		return names, nil, errProfile
	}
	known, err := profileFile(root, "known_hosts", false)
	if err != nil || !matchesKnownHost(known, d) {
		return names, nil, errProfile
	}
	matches := matchingProfiles(config, d)
	for name := range matches {
		names = append(names, name)
	}
	slices.Sort(names)
	if selected == "" {
		return names, nil, nil
	}
	key, ok := matches[selected]
	if !ok || filepath.Base(key) != key {
		return nil, nil, errProfile
	}
	raw, err := profileFile(root, key, true)
	if err != nil {
		return nil, nil, errProfile
	}
	defer zeroBytes(raw)
	signer, err := ssh.ParsePrivateKey(raw)
	if err != nil {
		return nil, nil, errProfile
	}
	return names, signer, nil
}

func (m *Manager) SSHProfiles(id string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, err := m.load(id)
	if err != nil {
		return nil, err
	}
	if d.Paused || d.Adoption != domain.AdoptionPairable || !d.Bound() || deviceProtocol(d) != domain.ProtocolSSH || d.SSHProfile != "" {
		return nil, fmt.Errorf("%w: confirm an SSH device first", ErrInvalidState)
	}
	names, _, _ := m.profiles(d, "")
	return names, nil
}
