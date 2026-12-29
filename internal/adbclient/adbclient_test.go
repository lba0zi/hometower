package adbclient_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/adbclient"
	"github.com/lba0zi/hometower/internal/testadb"
)

func TestIdentityGeneratesAOSPPublicKeyAndDeterministicCertificate(t *testing.T) {
	identity, err := adbclient.GenerateIdentity("dev-android-1")
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	fields := strings.Fields(identity.PublicKeyLine)
	if len(fields) != 2 || fields[1] != "hometower:dev-android-1" {
		t.Fatalf("unexpected AOSP public key line: %q", identity.PublicKeyLine)
	}
	blob, err := base64.StdEncoding.DecodeString(fields[0])
	if err != nil {
		t.Fatalf("decode AOSP blob: %v", err)
	}
	if len(blob) != 524 {
		t.Fatalf("the AOSP RSAPublicKey struct must be 524 bytes, got %d", len(blob))
	}
	if words := binary.LittleEndian.Uint32(blob[0:4]); words != 64 {
		t.Fatalf("the modulus size words must be 64, got %d", words)
	}
	if exponent := binary.LittleEndian.Uint32(blob[520:524]); exponent != 65537 {
		t.Fatalf("the exponent must be 65537, got %d", exponent)
	}

	// n0inv must satisfy n0inv * n == -1 (mod 2^32) over the low word.
	modulusLE := blob[8 : 8+256]
	n := identity.Private.PublicKey.N
	low := uint32(n.Uint64())
	n0inv := binary.LittleEndian.Uint32(blob[4:8])
	if n0inv*low != ^uint32(0) {
		t.Fatalf("n0inv %#x does not match the modulus low word %#x", n0inv, low)
	}

	// Parse the line back independently and compare it with the key.
	parsed, err := adbclient.ParseAOSPPublicKey(identity.PublicKeyLine)
	if err != nil {
		t.Fatalf("parse AOSP key: %v", err)
	}
	if parsed.N.Cmp(n) != 0 || parsed.E != 65537 {
		t.Fatalf("the parsed AOSP key does not match the generated key")
	}
	if len(modulusLE) != 256 || modulusLE[0] != byte(n.Bytes()[len(n.Bytes())-1]) {
		t.Fatalf("the modulus must be little endian")
	}
	if !strings.HasPrefix(identity.Fingerprint, "SHA256:") || identity.Fingerprint == "SHA256:" {
		t.Fatalf("unexpected public key fingerprint: %q", identity.Fingerprint)
	}

	// The TLS client certificate must be a valid client certificate backed
	// by the same RSA key.
	leaf := identity.Certificate.Leaf
	if leaf == nil {
		t.Fatal("the identity must carry its parsed leaf certificate")
	}
	pub, ok := leaf.PublicKey.(*rsa.PublicKey)
	if !ok || pub.N.Cmp(n) != 0 || pub.E != 65537 {
		t.Fatal("the certificate must carry the device RSA key")
	}
	if len(leaf.ExtKeyUsage) == 0 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("the cert must carry the client auth usage: %+v", leaf.ExtKeyUsage)
	}

	encoded, err := adbclient.MarshalPrivate(identity)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	if bytes.Contains(encoded, []byte("hometower:")) {
		t.Fatal("private key material must not carry public metadata")
	}
	restored, err := adbclient.ParseIdentity("dev-android-1", encoded)
	if err != nil {
		t.Fatalf("parse identity: %v", err)
	}
	if restored.PublicKeyLine != identity.PublicKeyLine || restored.Fingerprint != identity.Fingerprint {
		t.Fatal("the restored identity must derive the same public key")
	}
	if !bytes.Equal(restored.Certificate.Certificate[0], identity.Certificate.Certificate[0]) {
		t.Fatal("the certificate must be deterministic from the key")
	}

	second, err := adbclient.GenerateIdentity("dev-android-1")
	if err != nil {
		t.Fatalf("generate second identity: %v", err)
	}
	if second.PublicKeyLine == identity.PublicKeyLine {
		t.Fatal("every device must get its own key pair")
	}

	// AOSP adbd verifies the raw 20-byte token as the SHA-1 digest itself
	// (RSA_verify(NID_sha1, token, 20, ...)), so the signature must verify
	// with rsa.VerifyPKCS1v15 over the unhashed token.
	rawToken := []byte("01234567890123456789")
	signature, err := identity.SignToken(rawToken)
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	if rsa.VerifyPKCS1v15(&identity.Private.PublicKey, crypto.SHA1, rawToken, signature) != nil {
		t.Fatal("SignToken must sign the raw 20-byte token without hashing it again")
	}
	if !adbclient.VerifyTokenSignature(&identity.Private.PublicKey, rawToken, signature) {
		t.Fatal("the AUTH signature must verify")
	}
	otherToken := []byte("98765432109876543210")
	if adbclient.VerifyTokenSignature(&identity.Private.PublicKey, otherToken, signature) {
		t.Fatal("the AUTH signature must be bound to the token")
	}
	for _, bad := range [][]byte{nil, []byte("short"), bytes.Repeat([]byte{'x'}, 21)} {
		if _, err := identity.SignToken(bad); err == nil {
			t.Fatalf("a %d byte token must be refused", len(bad))
		}
		if adbclient.VerifyTokenSignature(&identity.Private.PublicKey, bad, signature) {
			t.Fatalf("a %d byte token must never verify", len(bad))
		}
	}

	if _, err := adbclient.ParseIdentity("dev", []byte("not a pem")); !errors.Is(err, adbclient.ErrInvalidPrivateKey) {
		t.Fatalf("invalid stored key must be refused, got %v", err)
	}
	if _, err := adbclient.ParseAOSPPublicKey("not-base64!"); !errors.Is(err, adbclient.ErrInvalidPublicKey) {
		t.Fatalf("invalid AOSP key must be refused, got %v", err)
	}
}

func TestADBPrivateKeyFitsWindowsCredentialManager(t *testing.T) {
	identity, err := adbclient.GenerateIdentity("dev-android-wincred")
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	encoded, err := adbclient.MarshalPrivate(identity)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	const winCredMaxBlobSize = 2560 // CRED_MAX_CREDENTIAL_BLOB_SIZE
	if len(encoded) == 0 || len(encoded) > winCredMaxBlobSize {
		t.Fatalf("the PKCS#8 ADB key must fit the Windows credential blob limit, got %d bytes", len(encoded))
	}
}

func TestProbeTLSAndPinnedDialRefuseACertificateChange(t *testing.T) {
	server, err := testadb.New(testadb.Options{TLS: true})
	if err != nil {
		t.Fatalf("start isolated adb-tls: %v", err)
	}
	t.Cleanup(server.Close)
	host, port := server.Host()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	presented, err := adbclient.ProbeTLS(ctx, host, port)
	if err != nil {
		t.Fatalf("probe TLS: %v", err)
	}
	if presented.Algorithm != adbclient.TLSHostKeyAlgorithm {
		t.Fatalf("unexpected probe algorithm: %q", presented.Algorithm)
	}
	if presented.Fingerprint != server.ServerFingerprint() {
		t.Fatalf("the probe must report the server certificate fingerprint: %q vs %q", presented.Fingerprint, server.ServerFingerprint())
	}
	if !strings.HasPrefix(presented.Fingerprint, "SHA256:") {
		t.Fatalf("unexpected fingerprint format: %q", presented.Fingerprint)
	}
	if server.ExecCount() != 0 {
		t.Fatal("a probe must never execute a command")
	}

	identity, err := adbclient.GenerateIdentity("dev-tls-1")
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	if err := server.TrustClientKey(identity.PublicKeyLine); err != nil {
		t.Fatalf("trust client key: %v", err)
	}
	expected := presented
	conn, err := adbclient.DialTLS(ctx, adbclient.Config{
		Address: host, Port: port, Identity: identity, Expected: &expected, Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial TLS: %v", err)
	}
	out, err := conn.RunLimited(ctx, "getprop ro.build.version.release && getprop ro.product.model", 4096)
	if err != nil {
		t.Fatalf("run limited: %v", err)
	}
	if strings.TrimSpace(string(out)) == "" {
		t.Fatal("the fixed probe must return the platform lines")
	}
	conn.Close()
	if server.ProbeExecCount() == 0 && server.ExecCount() == 0 {
		t.Fatal("the probe command must have run once")
	}

	// An untrusted client key must never complete the TLS handshake.
	other, err := adbclient.GenerateIdentity("dev-tls-2")
	if err != nil {
		t.Fatalf("generate other identity: %v", err)
	}
	if conn, err := adbclient.DialTLS(ctx, adbclient.Config{
		Address: host, Port: port, Identity: other, Expected: &expected, Timeout: 5 * time.Second,
	}); err == nil {
		conn.Close()
		t.Fatal("an untrusted client certificate must be refused")
	}

	// Rotating the server certificate must abort the connection and return
	// the structured mismatch without touching the binding.
	if err := server.RotateCertificate(); err != nil {
		t.Fatalf("rotate certificate: %v", err)
	}
	if conn, err := adbclient.DialTLS(ctx, adbclient.Config{
		Address: host, Port: port, Identity: identity, Expected: &expected, Timeout: 5 * time.Second,
	}); err == nil {
		conn.Close()
		t.Fatal("a changed server certificate must be refused")
	} else {
		if !errors.Is(err, adbclient.ErrHostKeyMismatch) {
			t.Fatalf("expected ErrHostKeyMismatch, got %v", err)
		}
		var mismatch *adbclient.MismatchError
		if !errors.As(err, &mismatch) {
			t.Fatalf("expected a structured mismatch, got %v", err)
		}
		if mismatch.Expected != expected || mismatch.Presented.Fingerprint != server.ServerFingerprint() {
			t.Fatalf("unexpected mismatch diff: %+v", mismatch)
		}
	}
}

func TestProbeTCPAndAUTHHandshake(t *testing.T) {
	server, err := testadb.New(testadb.Options{AutoTrust: true})
	if err != nil {
		t.Fatalf("start isolated adb-tcp: %v", err)
	}
	t.Cleanup(server.Close)
	host, port := server.Host()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	presented, err := adbclient.ProbeTCP(ctx, host, port)
	if err != nil {
		t.Fatalf("probe TCP: %v", err)
	}
	if presented.Algorithm != adbclient.TCPHostKeyAlgorithm || presented.Fingerprint != adbclient.TCPHostKeyFingerprint {
		t.Fatalf("adb-tcp must be labeled as plaintext: %+v", presented)
	}
	if server.ExecCount() != 0 {
		t.Fatal("a probe must never execute a command")
	}

	identity, err := adbclient.GenerateIdentity("dev-tcp-1")
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	expected := presented
	conn, err := adbclient.DialTCP(ctx, adbclient.Config{
		Address: host, Port: port, Identity: identity, Expected: &expected, Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial TCP: %v", err)
	}
	out, err := conn.RunLimited(ctx, "getprop ro.build.version.release && getprop ro.product.model", 4096)
	if err != nil {
		t.Fatalf("run limited: %v", err)
	}
	if !strings.Contains(string(out), "14") {
		t.Fatalf("unexpected probe answer: %q", out)
	}
	conn.Close()
	if server.AuthSignatureCount() < 1 || server.PublicKeyOfferCount() < 1 {
		t.Fatalf("the first pairing must sign AUTH and offer the AOSP key: sig=%d pub=%d",
			server.AuthSignatureCount(), server.PublicKeyOfferCount())
	}

	// Once the key is known, a later connection only signs the token.
	offersBefore := server.PublicKeyOfferCount()
	conn, err = adbclient.DialTCP(ctx, adbclient.Config{
		Address: host, Port: port, Identity: identity, Expected: &expected, Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("second dial TCP: %v", err)
	}
	conn.Close()
	if server.PublicKeyOfferCount() != offersBefore {
		t.Fatal("a known key must not be offered again")
	}

	// A wrong expected endpoint class is refused before connecting.
	wrong := adbclient.HostKey{Algorithm: adbclient.TLSHostKeyAlgorithm, Fingerprint: "SHA256:nope"}
	if _, err := adbclient.DialTCP(ctx, adbclient.Config{
		Address: host, Port: port, Identity: identity, Expected: &wrong, Timeout: 5 * time.Second,
	}); !errors.Is(err, adbclient.ErrHostKeyMismatch) {
		t.Fatalf("a mismatched binding must be refused, got %v", err)
	}
}

func TestADBTCPRefusesAnUntrustedKey(t *testing.T) {
	server, err := testadb.New(testadb.Options{AutoTrust: false})
	if err != nil {
		t.Fatalf("start isolated adb-tcp: %v", err)
	}
	t.Cleanup(server.Close)
	host, port := server.Host()
	identity, err := adbclient.GenerateIdentity("dev-tcp-untrusted")
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	expected := adbclient.PlaintextHostKey()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if conn, err := adbclient.DialTCP(ctx, adbclient.Config{
		Address: host, Port: port, Identity: identity, Expected: &expected, Timeout: 5 * time.Second,
	}); err == nil {
		conn.Close()
		t.Fatal("an untrusted ADB key must be refused")
	} else if !errors.Is(err, adbclient.ErrAuthRejected) {
		t.Fatalf("expected ErrAuthRejected, got %v", err)
	}
	if server.AuthSignatureCount() < 1 || server.PublicKeyOfferCount() < 1 {
		t.Fatal("the refusal must happen after signing and offering the public key")
	}
}

func TestRunLimitedBoundsTheOutputAndInterruptsOnClose(t *testing.T) {
	server, err := testadb.New(testadb.Options{AutoTrust: true})
	if err != nil {
		t.Fatalf("start isolated adb-tcp: %v", err)
	}
	t.Cleanup(server.Close)
	host, port := server.Host()
	identity, err := adbclient.GenerateIdentity("dev-tcp-limits")
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	expected := adbclient.PlaintextHostKey()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	server.SetOutput("large", strings.Repeat("A", 8192))
	conn, err := adbclient.DialTCP(ctx, adbclient.Config{
		Address: host, Port: port, Identity: identity, Expected: &expected, Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if _, err := conn.RunLimited(ctx, "large", 1024); !errors.Is(err, adbclient.ErrOutputTooLarge) {
		t.Fatalf("the output cap must be enforced, got %v", err)
	}
	conn.Close()

	// A live Close must interrupt a running call promptly.
	server.SetDelay("slow", 5*time.Second)
	conn, err = adbclient.DialTCP(ctx, adbclient.Config{
		Address: host, Port: port, Identity: identity, Expected: &expected, Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial slow: %v", err)
	}
	result := make(chan error, 1)
	go func() {
		_, err := conn.RunLimited(context.Background(), "slow", 1024)
		result <- err
	}()
	deadline := time.Now().Add(3 * time.Second)
	for server.ExecCountFor("slow") == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the slow command never started")
		}
		time.Sleep(10 * time.Millisecond)
	}
	start := time.Now()
	conn.Close()
	select {
	case err := <-result:
		if !errors.Is(err, adbclient.ErrInterrupted) {
			t.Fatalf("a closed connection must interrupt the call, got %v", err)
		}
		if time.Since(start) > 2*time.Second {
			t.Fatalf("Close took too long to interrupt the call: %s", time.Since(start))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not interrupt the running call")
	}

	// A context timeout must also stop a call with status_unknown.
	server.SetDelay("slow2", 5*time.Second)
	conn, err = adbclient.DialTCP(ctx, adbclient.Config{
		Address: host, Port: port, Identity: identity, Expected: &expected, Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial slow2: %v", err)
	}
	timedCtx, timedCancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer timedCancel()
	if _, err := conn.RunLimited(timedCtx, "slow2", 1024); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a timed out call must return DeadlineExceeded, got %v", err)
	}
	conn.Close()
}

func TestAndroidLegacyCertificatePinRemainsExact(t *testing.T) {
	server, err := testadb.New(testadb.Options{TLS: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	host, port := server.Host()
	identity, err := adbclient.GenerateIdentity("legacy-pin")
	if err != nil {
		t.Fatal(err)
	}
	if err := server.TrustClientKey(identity.PublicKeyLine); err != nil {
		t.Fatal(err)
	}
	old, err := adbclient.ProbeTLSForPin(t.Context(), host, port, "x509-sha256")
	if err != nil || old.Algorithm != "x509-sha256" || old.Fingerprint != server.CertificateFingerprint() {
		t.Fatal("legacy pin changed", err)
	}
	cfg := adbclient.Config{Address: host, Port: port, Identity: identity, Expected: &old}
	conn, err := adbclient.DialTLS(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if err := server.RenewCertificate(); err != nil {
		t.Fatal(err)
	}
	if _, err = adbclient.DialTLS(t.Context(), cfg); !errors.Is(err, adbclient.ErrHostKeyMismatch) {
		t.Fatal("legacy pins require explicit confirmation of a new certificate", err)
	}
}
