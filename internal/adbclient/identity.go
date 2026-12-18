// Package adbclient is the pure Go ADB transport of the takeover mode.
//
// It speaks exactly the small subset of the ADB protocol HomeTower needs:
// CNXN, AUTH, OPEN, OKAY, WRTE, CLSE and STLS. It never spawns the system
// adb daemon and never reads or writes ~/.android.
//
// Every Android device gets its own isolated RSA-2048 key pair. The private
// half is handed to the caller to store in the system keyring; it is never
// written to disk or to the ledger. The public half is encoded in the
// standard AOSP ADB public key format and the same key backs the self-signed
// X.509 client certificate of adb-tls.
package adbclient

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

const (
	// rsaKeyBits is the ADB key size. Android's AOSP public key struct is
	// fixed at 2048 bits (524 bytes on the wire).
	rsaKeyBits = 2048
	// adbModulusBytes is the size of the modulus and rr fields.
	adbModulusBytes = 2048 / 8
	// adbModulusWords is the modulus size in 32 bit words.
	adbModulusWords = adbModulusBytes / 4
	// adbPublicKeySize is the serialized RSAPublicKey struct size.
	adbPublicKeySize = 4 + 4 + adbModulusBytes + adbModulusBytes + 4

	// PublicKeyCommentPrefix is the marker comment appended to every AOSP
	// public key line HomeTower derives.
	PublicKeyCommentPrefix = "hometower:"
)

// Errors returned by this package.
var (
	ErrInvalidPrivateKey = errors.New("adbclient: the stored ADB private key could not be parsed")
	ErrInvalidPublicKey  = errors.New("adbclient: the ADB public key is not in the AOSP format")
)

// Identity is the isolated per-device ADB key material.
//
// Private is only ever handed to the keyring by the caller. PublicKeyLine is
// the exact "base64 blob comment" form Android expects in AUTH_RSAPUBLICKEY
// and in its trusted key list.
type Identity struct {
	DeviceID      string
	Private       *rsa.PrivateKey
	PublicKeyLine string
	KeyComment    string
	// Fingerprint is the SHA-256 fingerprint of the 524 byte AOSP public key
	// struct, rendered as "SHA256:<base64>".
	Fingerprint string
	// Certificate is the self-signed X.509 client certificate of adb-tls.
	Certificate tls.Certificate
}

// Comment returns the unique marker comment of a device identity.
func Comment(deviceID string) string { return PublicKeyCommentPrefix + deviceID }

// GenerateIdentity creates a fresh RSA-2048 key pair for one device and
// derives its AOSP public key line, fingerprint and TLS client certificate.
func GenerateIdentity(deviceID string) (*Identity, error) {
	if strings.TrimSpace(deviceID) == "" {
		return nil, errors.New("adbclient: a device identifier is required")
	}
	key, err := rsa.GenerateKey(rand.Reader, rsaKeyBits)
	if err != nil {
		return nil, fmt.Errorf("adbclient: generate the device RSA key: %w", err)
	}
	return identityFromKey(deviceID, key)
}

func identityFromKey(deviceID string, key *rsa.PrivateKey) (*Identity, error) {
	if key == nil || key.N == nil || key.N.BitLen() != rsaKeyBits {
		return nil, fmt.Errorf("%w: expected an RSA-%d key", ErrInvalidPrivateKey, rsaKeyBits)
	}
	blob, err := marshalAOSPBlock(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	comment := Comment(deviceID)
	line := base64.StdEncoding.EncodeToString(blob) + " " + comment
	certificate, err := clientCertificate(deviceID, key)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(blob)
	return &Identity{
		DeviceID:      deviceID,
		Private:       key,
		PublicKeyLine: line,
		KeyComment:    comment,
		Fingerprint:   "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]),
		Certificate:   certificate,
	}, nil
}

// MarshalPrivate encodes the per-device private key as PKCS#8 PEM for the
// system keyring. The result is the only representation the caller may store.
func MarshalPrivate(identity *Identity) ([]byte, error) {
	if identity == nil || identity.Private == nil {
		return nil, errors.New("adbclient: no device identity")
	}
	der, err := x509.MarshalPKCS8PrivateKey(identity.Private)
	if err != nil {
		return nil, fmt.Errorf("adbclient: marshal the device private key: %w", err)
	}
	block := &pem.Block{Type: "PRIVATE KEY", Bytes: der}
	return pem.EncodeToMemory(block), nil
}

// ParseIdentity turns the stored PKCS#8 key material back into an identity
// for the same device. Everything except the private key is derived again
// from the key, so a rotated key can never keep an old public line or cert.
func ParseIdentity(deviceID string, encoded []byte) (*Identity, error) {
	block, _ := pem.Decode(encoded)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("%w: expected a PKCS#8 PEM block", ErrInvalidPrivateKey)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPrivateKey, err)
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%w: not an RSA private key", ErrInvalidPrivateKey)
	}
	if err := key.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPrivateKey, err)
	}
	return identityFromKey(deviceID, key)
}

// SignToken signs an ADB AUTH token with RSA PKCS#1 v1.5 SHA-1, which is the
// signature scheme required by the ADB protocol.
//
// AOSP adbd verifies the signature with OpenSSL RSA_verify(NID_sha1, token,
// 20, ...), which treats the raw 20-byte challenge token directly as the
// digest. The token is therefore passed to SignPKCS1v15 unchanged and is
// never hashed a second time.
func (i *Identity) SignToken(token []byte) ([]byte, error) {
	if i == nil || i.Private == nil {
		return nil, errors.New("adbclient: no device identity")
	}
	if len(token) != sha1.Size {
		return nil, fmt.Errorf("adbclient: an ADB AUTH token must be %d bytes, got %d", sha1.Size, len(token))
	}
	return rsa.SignPKCS1v15(rand.Reader, i.Private, crypto.SHA1, token)
}

// VerifyTokenSignature checks a PKCS#1 v1.5 SHA-1 AUTH signature against an
// RSA public key. The 20-byte token is the digest itself and is not hashed.
func VerifyTokenSignature(pub *rsa.PublicKey, token, signature []byte) bool {
	if pub == nil || len(token) != sha1.Size {
		return false
	}
	return rsa.VerifyPKCS1v15(pub, crypto.SHA1, token, signature) == nil
}

// marshalAOSPBlock renders the 524 byte AOSP RSAPublicKey struct.
//
// Layout (all little endian):
//
//	uint32 modulus_size_words (64)
//	uint32 n0inv              (-1 / n mod 2^32)
//	byte[256] modulus         (little endian)
//	byte[256] rr              (R^2 mod n, little endian)
//	uint32 exponent
func marshalAOSPBlock(pub *rsa.PublicKey) ([]byte, error) {
	if pub == nil || pub.N == nil || pub.N.Sign() <= 0 || pub.E <= 0 {
		return nil, ErrInvalidPublicKey
	}
	if pub.N.BitLen() > rsaKeyBits {
		return nil, fmt.Errorf("%w: modulus is larger than %d bits", ErrInvalidPublicKey, rsaKeyBits)
	}
	if pub.E > int(^uint32(0)) {
		return nil, ErrInvalidPublicKey
	}
	modulusLE, err := littleEndianFixed(pub.N, adbModulusBytes)
	if err != nil {
		return nil, err
	}
	// R = 2^(modulus bytes * 8); rr = R^2 mod n.
	rr := new(big.Int).Exp(big.NewInt(2), big.NewInt(2*adbModulusBytes*8), pub.N)
	rrLE, err := littleEndianFixed(rr, adbModulusBytes)
	if err != nil {
		return nil, err
	}

	n0 := uint32(pub.N.Uint64())
	inv := uint32(1)
	for i := 0; i < 5; i++ {
		inv *= 2 - n0*inv
	}
	n0inv := -inv

	blob := make([]byte, adbPublicKeySize)
	binary.LittleEndian.PutUint32(blob[0:4], adbModulusWords)
	binary.LittleEndian.PutUint32(blob[4:8], n0inv)
	copy(blob[8:8+adbModulusBytes], modulusLE)
	copy(blob[8+adbModulusBytes:8+2*adbModulusBytes], rrLE)
	binary.LittleEndian.PutUint32(blob[8+2*adbModulusBytes:adbPublicKeySize], uint32(pub.E))
	return blob, nil
}

// littleEndianFixed renders value as a fixed width little endian byte slice.
func littleEndianFixed(value *big.Int, size int) ([]byte, error) {
	if value == nil || value.Sign() < 0 {
		return nil, ErrInvalidPublicKey
	}
	bigEndian := value.Bytes()
	if len(bigEndian) > size {
		return nil, ErrInvalidPublicKey
	}
	out := make([]byte, size)
	for i := 0; i < len(bigEndian); i++ {
		out[i] = bigEndian[len(bigEndian)-1-i]
	}
	return out, nil
}

// ParseAOSPPublicKey parses an AOSP ADB public key line ("base64 [comment]")
// back into an RSA public key. It exists for verification code and tests.
func ParseAOSPPublicKey(line string) (*rsa.PublicKey, error) {
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) == 0 {
		return nil, ErrInvalidPublicKey
	}
	blob, err := base64.StdEncoding.DecodeString(fields[0])
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPublicKey, err)
	}
	return parseAOSPBlock(blob)
}

func parseAOSPBlock(blob []byte) (*rsa.PublicKey, error) {
	if len(blob) != adbPublicKeySize {
		return nil, fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidPublicKey, adbPublicKeySize, len(blob))
	}
	words := binary.LittleEndian.Uint32(blob[0:4])
	if words != adbModulusWords {
		return nil, fmt.Errorf("%w: unexpected modulus size %d", ErrInvalidPublicKey, words)
	}
	n := new(big.Int).SetBytes(reverseCopy(blob[8 : 8+adbModulusBytes]))
	e := binary.LittleEndian.Uint32(blob[8+2*adbModulusBytes : adbPublicKeySize])
	if n.Sign() <= 0 || e == 0 {
		return nil, ErrInvalidPublicKey
	}
	if n.BitLen() > rsaKeyBits {
		return nil, ErrInvalidPublicKey
	}
	return &rsa.PublicKey{N: n, E: int(e)}, nil
}

func reverseCopy(in []byte) []byte {
	out := make([]byte, len(in))
	for i := range in {
		out[len(in)-1-i] = in[i]
	}
	return out
}

// clientCertificate builds a deterministic self-signed client certificate
// from the device key. The serial and the validity window depend only on the
// key and the device id, so the same key always yields the same certificate.
func clientCertificate(deviceID string, key *rsa.PrivateKey) (tls.Certificate, error) {
	seed := sha256.Sum256(append([]byte(deviceID+"\x00"), key.N.Bytes()...))
	serial := new(big.Int).SetBytes(seed[:16])
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: Comment(deviceID), Organization: []string{"hometower"}},
		NotBefore:             time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2120, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("adbclient: create the device certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("adbclient: parse the device certificate: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

// CertificateFingerprint returns the pinned "SHA256:<base64>" fingerprint of
// a DER encoded X.509 certificate.
func CertificateFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}
