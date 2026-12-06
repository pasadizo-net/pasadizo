package wireguard

import (
	"crypto/rand"
	"encoding/hex"
	"math/big"
	"net"
	"strings"
	"time"

	"github.com/pasadizo-net/pasadizo/option"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	messageInitiationType = 1
	messageInitiationSize = 148

	defaultNoiseMinSize = 40
	defaultNoiseMaxSize = 70
	maxNoiseCount       = 128
	maxNoiseSize        = 1280
)

// Noise is what a client sends to its peer before each handshake initiation: the
// fixed packets, then count packets of random bytes, to blur the start of the flow
// for an observer. A peer drops them, as they are no WireGuard message.
type Noise struct {
	packets [][]byte
	count   int
	minSize int
	maxSize int
	delay   time.Duration
}

func NewNoise(options *option.WireGuardNoiseOptions) (*Noise, error) {
	if options == nil {
		return nil, nil
	}
	noise := &Noise{
		count:   options.Count,
		minSize: options.MinSize,
		maxSize: options.MaxSize,
		delay:   time.Duration(options.Delay),
	}
	for i, packetString := range options.Packets {
		packet, err := hex.DecodeString(strings.TrimPrefix(strings.ReplaceAll(packetString, " ", ""), "0x"))
		if err != nil {
			return nil, E.Cause(err, "decode noise packet ", i)
		}
		if len(packet) == 0 || len(packet) > maxNoiseSize {
			return nil, E.New("noise packet ", i, " must be 1 to ", maxNoiseSize, " bytes")
		}
		noise.packets = append(noise.packets, packet)
	}
	if noise.count < 0 || noise.count > maxNoiseCount {
		return nil, E.New("noise count must be 0 to ", maxNoiseCount)
	}
	if noise.minSize == 0 && noise.maxSize == 0 {
		noise.minSize, noise.maxSize = defaultNoiseMinSize, defaultNoiseMaxSize
	}
	if noise.minSize < 1 || noise.maxSize < noise.minSize || noise.maxSize > maxNoiseSize {
		return nil, E.New("noise sizes must satisfy 1 <= min_size <= max_size <= ", maxNoiseSize)
	}
	if noise.delay < 0 || noise.delay > time.Second {
		return nil, E.New("noise delay must be 0 to 1s")
	}
	if noise.count == 0 && len(noise.packets) == 0 {
		return nil, E.New("noise sends nothing: set count or packets")
	}
	return noise, nil
}

func isHandshakeInitiation(packet []byte) bool {
	return len(packet) == messageInitiationSize && packet[0] == messageInitiationType
}

func (n *Noise) send(conn net.PacketConn, destination net.Addr) error {
	total := len(n.packets) + n.count
	for i := range total {
		var packet []byte
		if i < len(n.packets) {
			packet = n.packets[i]
		} else {
			size := n.minSize
			if n.maxSize > n.minSize {
				extra, err := rand.Int(rand.Reader, big.NewInt(int64(n.maxSize-n.minSize+1)))
				if err != nil {
					return err
				}
				size += int(extra.Int64())
			}
			packet = make([]byte, size)
			_, err := rand.Read(packet)
			if err != nil {
				return err
			}
			// A first byte of 1 to 4 would look like a WireGuard message type.
			if packet[0] >= 1 && packet[0] <= 4 {
				packet[0] += 4
			}
		}
		_, err := conn.WriteTo(packet, destination)
		if err != nil {
			return err
		}
		if n.delay > 0 && i < total-1 {
			time.Sleep(n.delay)
		}
	}
	return nil
}
