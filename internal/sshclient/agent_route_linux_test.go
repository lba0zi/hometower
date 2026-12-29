package sshclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

type testChannel struct {
	ssh.Channel
	outer net.Conn
}

func (c testChannel) LocalAddr() net.Addr                { return c.outer.LocalAddr() }
func (c testChannel) RemoteAddr() net.Addr               { return c.outer.RemoteAddr() }
func (c testChannel) SetDeadline(t time.Time) error      { return c.outer.SetDeadline(t) }
func (c testChannel) SetReadDeadline(t time.Time) error  { return c.outer.SetReadDeadline(t) }
func (c testChannel) SetWriteDeadline(t time.Time) error { return c.outer.SetWriteDeadline(t) }
func TestLocalAgentJumpEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	socket := filepath.Join(t.TempDir(), "a")
	sock, e := net.Listen("unix", socket)
	if e != nil {
		t.Fatal(e)
	}
	defer sock.Close()
	ring := agent.NewKeyring()
	var identity ssh.Signer
	for range 2 {
		_, key, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		if e = ring.Add(agent.AddedKey{PrivateKey: key}); e != nil {
			t.Fatal(e)
		}
		identity, e = ssh.NewSignerFromKey(key)
		if e != nil {
			t.Fatal(e)
		}
	}
	go func() {
		conn, e := sock.Accept()
		if e == nil {
			defer conn.Close()
			_ = agent.ServeAgent(ring, conn)
		}
	}()
	t.Setenv("SSH_AUTH_SOCK", socket)
	gateway, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer gateway.Close()
	host, dest, client := mockRouteSigner(t), mockRouteSigner(t), mockRouteSigner(t)
	cfg := func(host, caller ssh.Signer) *ssh.ServerConfig {
		s := &ssh.ServerConfig{PublicKeyCallback: func(meta ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if ssh.FingerprintSHA256(k) != ssh.FingerprintSHA256(caller.PublicKey()) {
				return nil, errRoute
			}
			return nil, nil
		}}
		s.AddHostKey(host)
		return s
	}
	done := make(chan error, 1)
	go func() {
		raw, e := gateway.Accept()
		if e != nil {
			done <- e
			return
		}
		defer raw.Close()
		raw.SetDeadline(time.Now().Add(5 * time.Second))
		g, chs, reqs, e := ssh.NewServerConn(raw, cfg(host, identity))
		if e != nil {
			done <- e
			return
		}
		defer g.Close()
		go ssh.DiscardRequests(reqs)
		ch := <-chs
		if ch == nil || ch.ChannelType() != "direct-tcpip" {
			done <- errRoute
			return
		}
		inner, requests, e := ch.Accept()
		if e != nil {
			done <- e
			return
		}
		defer inner.Close()
		go ssh.DiscardRequests(requests)
		target, _, _, e := ssh.NewServerConn(testChannel{inner, raw}, cfg(dest, client))
		if e != nil {
			done <- e
			return
		}
		defer target.Close()
		done <- nil
	}()
	r := route{Target: "127.0.0.1:2222", Jump: gateway.Addr().String(), User: "operator", Timeout: 3, HostKey: ssh.FingerprintSHA256(host.PublicKey()), Identity: ssh.FingerprintSHA256(identity.PublicKey())}
	b, _ := json.Marshal([]route{r})
	t.Setenv("HOMETOWER_SSH_ROUTES", string(b))
	pin := HostKeyOf(dest.PublicKey())
	conn, e := Dial(ctx, Config{Username: "fixture", Address: "127.0.0.1", Port: 2222, Expected: &pin, Signer: client})
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	if !conn.HostKey().Equal(pin) {
		t.Fatal("target identity")
	}
}
