package adbclient

import (
	"context"
	"crypto/tls"
	"errors"
	"net"

	"github.com/pgaskin/go-adb/adb/adbproto/pairconn"
)

// PairWireless uses the stored AOSP public key line verbatim. Re-encoding it
// via adbpair.Client can panic on a valid key with a leading zero in a
// fixed-width field. Keep authentication and packet handling in pairconn.
// Only the separate pinned debugger connection can establish device trust.
func (id *Identity) PairWireless(ctx context.Context, socket net.Conn, code []byte) error {
	defer socket.Close()
	stop := context.AfterFunc(ctx, func() { socket.Close() })
	defer stop()
	conn := tls.Client(socket, &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{id.Certificate},
		// The temporary pairing endpoint is authenticated by pairconn
		// with the one-time code bound to this TLS session.
		InsecureSkipVerify: true,
	})
	if err := conn.HandshakeContext(ctx); err != nil {
		return err
	}
	password, err := pairconn.Password(code, conn.ConnectionState())
	if err != nil {
		return err
	}
	defer clear(password)
	auth, err := pairconn.NewAuth(pairconn.Client, password, nil)
	if err != nil {
		return err
	}
	// This channel is a TCP connection, and the two packet types have
	// fixed, small payloads. Cancellation closes the socket in either phase.
	exchange := func(kind pairconn.PacketType, payload []byte) ([]byte, error) {
		if err := pairconn.WritePacket(conn, kind, payload); err != nil {
			return nil, err
		}
		return pairconn.ReadPacketType(conn, kind)
	}
	reply, err := exchange(pairconn.PacketSPAKE2, auth.Message())
	if err != nil {
		return err
	}
	if err := auth.Init(reply); err != nil {
		return err
	}
	host := pairconn.PeerInfo{Type: pairconn.PeerInfoPublicKey, Data: []byte(id.PublicKeyLine)}
	payload, err := host.MarshalBinary()
	if err != nil {
		return err
	}
	sealed, err := auth.Encrypt(payload)
	if err != nil {
		return err
	}
	reply, err = exchange(pairconn.PacketPeerInfo, sealed)
	if err != nil {
		return err
	}
	data, err := auth.Decrypt(reply)
	if err != nil {
		return err
	}
	var peer pairconn.PeerInfo
	if err := peer.UnmarshalBinary(data); err != nil {
		return err
	}
	if peer.Type != pairconn.PeerInfoDeviceGUID || len(peer.Data) == 0 {
		return errors.New("adbclient: invalid pairing response")
	}
	return ctx.Err()
}
