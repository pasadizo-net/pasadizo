package icmptunnel

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"golang.org/x/crypto/chacha20poly1305"
)

// A tunnel packet, the data of one ICMP message:
//
//	+------------+---------------+--------------------------+
//	| session id | packet number | ciphertext and 16 B tag  |
//	+------------+---------------+--------------------------+
//	|     8      |       8       |          >= 16           |
//	+------------+---------------+--------------------------+
//
// The plaintext is sealed with ChaCha20-Poly1305 under a key of the session
// and of the direction, with the packet number as the nonce and the clear
// header as the additional data. The 16 header bytes are then masked with
// AES-128 of the first 16 ciphertext bytes under a key of the password, as
// QUIC protects its header, so no two packets share a visible byte and a flow
// classifier sees nothing but random data. The receiver unmasks the header
// with the password's key before it knows the session.
const (
	headerLen = 16
	tagLen    = chacha20poly1305.Overhead
	overhead  = headerLen + tagLen
	sampleLen = 16
)

const kdfSalt = "pasadizo icmp-tunnel v1"

var errAuth = errors.New("icmp-tunnel: packet does not authenticate")

// keyring holds what the password derives: the header mask and the master
// secret that every session key comes from.
type keyring struct {
	mask   cipher.Block
	master []byte
}

func newKeyring(password string) (*keyring, error) {
	if password == "" {
		return nil, errors.New("icmp-tunnel: missing password")
	}
	master, err := hkdf.Key(sha256.New, []byte(password), []byte(kdfSalt), "master", 32)
	if err != nil {
		return nil, err
	}
	maskKey, err := hkdf.Expand(sha256.New, master, "header mask", 16)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(maskKey)
	if err != nil {
		return nil, err
	}
	return &keyring{mask: block, master: master}, nil
}

// sessionKeys returns the AEADs of one session: the client sends with c2s and
// the server with s2c, so the two directions never share a nonce.
func (k *keyring) sessionKeys(sid uint64) (c2s, s2c cipher.AEAD, err error) {
	var info [8 + 4]byte
	binary.BigEndian.PutUint64(info[:8], sid)
	copy(info[8:], "c2s ")
	c2sKey, err := hkdf.Expand(sha256.New, k.master, string(info[:]), chacha20poly1305.KeySize)
	if err != nil {
		return nil, nil, err
	}
	copy(info[8:], "s2c ")
	s2cKey, err := hkdf.Expand(sha256.New, k.master, string(info[:]), chacha20poly1305.KeySize)
	if err != nil {
		return nil, nil, err
	}
	c2s, err = chacha20poly1305.New(c2sKey)
	if err != nil {
		return nil, nil, err
	}
	s2c, err = chacha20poly1305.New(s2cKey)
	return c2s, s2c, err
}

// seal writes the packet of plaintext into dst, which must have room for
// len(plaintext)+overhead bytes, and returns it. plaintext must not overlap dst.
func (k *keyring) seal(dst []byte, aead cipher.AEAD, sid, pn uint64, plaintext []byte) []byte {
	binary.BigEndian.PutUint64(dst[0:8], sid)
	binary.BigEndian.PutUint64(dst[8:16], pn)
	var nonce [chacha20poly1305.NonceSize]byte
	binary.BigEndian.PutUint64(nonce[4:], pn)
	ciphertext := aead.Seal(dst[headerLen:headerLen], nonce[:], plaintext, dst[:headerLen])
	k.maskHeader(dst[:headerLen], ciphertext)
	return dst[:headerLen+len(ciphertext)]
}

func (k *keyring) maskHeader(header, ciphertext []byte) {
	var mask [16]byte
	k.mask.Encrypt(mask[:], ciphertext[:sampleLen])
	for i := range header {
		header[i] ^= mask[i]
	}
}

// unmask reads the session id and the packet number of packet without
// changing it. ok is false for a packet too short to be a tunnel packet.
func (k *keyring) unmask(packet []byte) (sid, pn uint64, ok bool) {
	if len(packet) < overhead || len(packet) < headerLen+sampleLen {
		return 0, 0, false
	}
	var mask [16]byte
	k.mask.Encrypt(mask[:], packet[headerLen:headerLen+sampleLen])
	var header [headerLen]byte
	for i := range header {
		header[i] = packet[i] ^ mask[i]
	}
	return binary.BigEndian.Uint64(header[:8]), binary.BigEndian.Uint64(header[8:]), true
}

// open authenticates packet, whose header unmask has read, and decrypts it
// into dst.
func open(dst []byte, aead cipher.AEAD, sid, pn uint64, packet []byte) ([]byte, error) {
	var header [headerLen]byte
	binary.BigEndian.PutUint64(header[0:8], sid)
	binary.BigEndian.PutUint64(header[8:16], pn)
	var nonce [chacha20poly1305.NonceSize]byte
	binary.BigEndian.PutUint64(nonce[4:], pn)
	plaintext, err := aead.Open(dst[:0], nonce[:], packet[headerLen:], header[:])
	if err != nil {
		return nil, errAuth
	}
	return plaintext, nil
}
