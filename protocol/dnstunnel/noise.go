package dnstunnel

// The Noise channel is dnstt's (noise/noise.go, by David Fifield, CC0 1.0,
// https://www.bamsoftware.com/software/dnstt/), with a prologue of its own and
// a handshake payload that carries the client's settings.

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"sync"

	E "github.com/sagernet/sing/common/exceptions"

	"github.com/flynn/noise"
)

// KeyLength is the length of a public or a private key.
const KeyLength = 32

// noiseMaxPlaintext keeps each Noise message within a 16-bit length, with
// room for the authentication tag.
const noiseMaxPlaintext = 4096

var cipherSuite = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s)

func newNoiseConfig() noise.Config {
	return noise.Config{
		CipherSuite: cipherSuite,
		Pattern:     noise.HandshakeNK,
		Prologue:    []byte("pasadizo dnstunnel 2026-12-12"),
	}
}

// GenerateKeyPair returns a new private key and its public key.
func GenerateKeyPair() (privateKey []byte, publicKey []byte, err error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return key.Bytes(), key.PublicKey().Bytes(), nil
}

// PublicKey returns the public key of a private key.
func PublicKey(privateKey []byte) ([]byte, error) {
	key, err := ecdh.X25519().NewPrivateKey(privateKey)
	if err != nil {
		return nil, err
	}
	return key.PublicKey().Bytes(), nil
}

// DecodeKey reads a key of KeyLength bytes in hex.
func DecodeKey(s string) ([]byte, error) {
	key, err := hex.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(key) != KeyLength {
		return nil, E.New("key of ", len(key), " bytes, not ", KeyLength)
	}
	return key, nil
}

func readMessage(r io.Reader) ([]byte, error) {
	var length [2]byte
	if _, err := io.ReadFull(r, length[:]); err != nil {
		return nil, err
	}
	message := make([]byte, binary.BigEndian.Uint16(length[:]))
	_, err := io.ReadFull(r, message)
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return message, err
}

func writeMessage(w io.Writer, message []byte) error {
	buffer := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(message)), uint16(len(message)))
	_, err := w.Write(append(buffer, message...))
	return err
}

// noiseConn encrypts what it writes to conn and decrypts what it reads from
// it, in length-prefixed Noise transport messages.
type noiseConn struct {
	net.Conn
	sendAccess sync.Mutex
	sendCipher *noise.CipherState
	recvCipher *noise.CipherState
	pending    []byte
}

func (c *noiseConn) Read(p []byte) (int, error) {
	for len(c.pending) == 0 {
		message, err := readMessage(c.Conn)
		if err != nil {
			return 0, err
		}
		c.pending, err = c.recvCipher.Decrypt(message[:0], nil, message)
		if err != nil {
			return 0, err
		}
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

func (c *noiseConn) Write(p []byte) (int, error) {
	c.sendAccess.Lock()
	defer c.sendAccess.Unlock()
	total := 0
	for len(p) > 0 {
		n := min(len(p), noiseMaxPlaintext)
		message, err := c.sendCipher.Encrypt(nil, nil, p[:n])
		if err != nil {
			return total, err
		}
		if err = writeMessage(c.Conn, message); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

// noiseClient runs the client side of the handshake on conn, with payload in
// its first message, and returns the encrypted channel.
func noiseClient(conn net.Conn, serverPublicKey []byte, payload []byte) (net.Conn, error) {
	config := newNoiseConfig()
	config.Initiator = true
	config.PeerStatic = serverPublicKey
	state, err := noise.NewHandshakeState(config)
	if err != nil {
		return nil, err
	}
	// -> e, es
	message, _, _, err := state.WriteMessage(nil, payload)
	if err != nil {
		return nil, err
	}
	if err = writeMessage(conn, message); err != nil {
		return nil, err
	}
	// <- e, ee
	message, err = readMessage(conn)
	if err != nil {
		return nil, err
	}
	reply, sendCipher, recvCipher, err := state.ReadMessage(nil, message)
	if err != nil {
		return nil, E.Cause(err, "handshake")
	}
	if len(reply) != 0 {
		return nil, E.New("unexpected payload in the server's handshake")
	}
	return &noiseConn{Conn: conn, sendCipher: sendCipher, recvCipher: recvCipher}, nil
}

// noiseServer runs the server side of the handshake on conn. It passes the
// client's payload to accept before it answers, and fails the handshake when
// accept fails.
func noiseServer(conn net.Conn, privateKey []byte, accept func(payload []byte) error) (net.Conn, error) {
	publicKey, err := PublicKey(privateKey)
	if err != nil {
		return nil, err
	}
	config := newNoiseConfig()
	config.StaticKeypair = noise.DHKey{Private: privateKey, Public: publicKey}
	state, err := noise.NewHandshakeState(config)
	if err != nil {
		return nil, err
	}
	// -> e, es
	message, err := readMessage(conn)
	if err != nil {
		return nil, err
	}
	payload, _, _, err := state.ReadMessage(nil, message)
	if err != nil {
		return nil, E.Cause(err, "handshake")
	}
	if err = accept(payload); err != nil {
		return nil, err
	}
	// <- e, ee
	message, recvCipher, sendCipher, err := state.WriteMessage(nil, nil)
	if err != nil {
		return nil, err
	}
	if err = writeMessage(conn, message); err != nil {
		return nil, err
	}
	return &noiseConn{Conn: conn, sendCipher: sendCipher, recvCipher: recvCipher}, nil
}
