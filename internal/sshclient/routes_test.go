package sshclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func mockRouteSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, k, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	s, e := ssh.NewSignerFromKey(k)
	if e != nil {
		t.Fatal(e)
	}
	return s
}

func TestRouteConfig(t *testing.T) {
	for _, bad := range []string{"", "null", "[] []", `[{"target":"example.org:22","timeoutSeconds":1}]`, `[{"target":"127.0.0.1:22","jump":"127.0.0.1:23","timeoutSeconds":10}]`, `[{"target":"127.0.0.1:22","timeoutSeconds":70}]`, `[{"target":"127.0.0.1:22","timeoutSeconds":10,"command":"ignored"}]`} {
		t.Setenv("HOMETOWER_SSH_ROUTES", bad)
		if CheckRoutes() == nil {
			t.Fatal("bad route accepted")
		}
	}
	t.Setenv("HOMETOWER_SSH_ROUTES", `[{"target":"127.0.0.1:22","timeoutSeconds":10}]`)
	if e := CheckRoutes(); e != nil {
		t.Fatal(e)
	}
}

func TestIsolatedJumpTransport(t *testing.T) {
	for _, mismatch := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		listener, e := net.Listen("tcp", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		defer listener.Close()
		host, identity := mockRouteSigner(t), mockRouteSigner(t)
		r := route{Target: "127.0.0.1:2222", Jump: listener.Addr().String(), User: "operator", Timeout: 3, HostKey: ssh.FingerprintSHA256(host.PublicKey()), Identity: ssh.FingerprintSHA256(identity.PublicKey())}
		if mismatch {
			r.HostKey = r.Identity
		}
		b, _ := json.Marshal([]route{r})
		t.Setenv("HOMETOWER_SSH_ROUTES", string(b))
		if e := CheckRoutes(); e != nil {
			t.Fatal(e)
		}
		t.Setenv("SSH_AUTH_SOCK", "")
		if conn, e := dialRaw(ctx, Config{Address: "127.0.0.1", Port: 2222}); e == nil || conn != nil || !strings.Contains(e.Error(), "identity") && !strings.Contains(e.Error(), "agent") {
			t.Fatal("missing agent should stop before dialing")
		}
		done := make(chan bool, 1)
		go func() {
			raw, e := listener.Accept()
			if e != nil {
				done <- false
				return
			}
			defer raw.Close()
			raw.SetDeadline(time.Now().Add(4 * time.Second))
			config := &ssh.ServerConfig{PublicKeyCallback: func(meta ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
				if meta.User() != r.User || ssh.FingerprintSHA256(k) != r.Identity {
					return nil, errRoute
				}
				return nil, nil
			}}
			config.AddHostKey(host)
			server, channels, requests, e := ssh.NewServerConn(raw, config)
			if e != nil {
				done <- mismatch
				return
			}
			defer server.Close()
			go ssh.DiscardRequests(requests)
			ch := <-channels
			if ch == nil || ch.ChannelType() != "direct-tcpip" {
				done <- false
				return
			}
			var dst struct {
				Host   string
				Port   uint32
				Source string
				From   uint32
			}
			if ssh.Unmarshal(ch.ExtraData(), &dst) != nil || dst.Host != "127.0.0.1" || dst.Port != 2222 {
				done <- false
				return
			}
			stream, req, e := ch.Accept()
			if e != nil {
				done <- false
				return
			}
			defer stream.Close()
			go ssh.DiscardRequests(req)
			_, e = stream.Write([]byte("fixture"))
			done <- e == nil
		}()
		conn, e := through(ctx, r, identity)
		if mismatch {
			if e == nil {
				conn.Close()
				t.Fatal("unverified gateway")
			}
		} else {
			if e != nil {
				t.Fatal(e)
			}
			b := make([]byte, 7)
			_, e = io.ReadFull(conn, b)
			conn.Close()
			if e != nil || string(b) != "fixture" {
				t.Fatal("missing stream", e)
			}
		}
		if !<-done {
			t.Fatal("unexpected gateway request")
		}
	}
}
