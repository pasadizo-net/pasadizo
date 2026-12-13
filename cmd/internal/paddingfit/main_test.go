package main

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	ptls "github.com/pasadizo-net/pasadizo/common/tls"
)

// wireLog records what each side of a connection writes, in order.
type wireLog struct {
	access sync.Mutex
	writes []wireWrite
}

type wireWrite struct {
	fromClient bool
	data       []byte
}

type loggedConn struct {
	net.Conn
	log        *wireLog
	fromClient bool
}

func (c *loggedConn) Write(b []byte) (int, error) {
	c.log.access.Lock()
	c.log.writes = append(c.log.writes, wireWrite{fromClient: c.fromClient, data: bytes.Clone(b)})
	c.log.access.Unlock()
	return c.Conn.Write(b)
}

// writePcap writes the logged writes as IPv4 TCP segments of at most mss
// bytes, with a SYN in each direction that announces mss and timestamps.
func writePcap(t *testing.T, path string, writes []wireWrite, mss int) {
	t.Helper()
	var out bytes.Buffer
	header := make([]byte, 24)
	binary.LittleEndian.PutUint32(header[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(header[4:6], 2)
	binary.LittleEndian.PutUint16(header[6:8], 4)
	binary.LittleEndian.PutUint32(header[16:20], 65535)
	binary.LittleEndian.PutUint32(header[20:24], linkTypeRaw)
	out.Write(header)
	clock := time.Unix(1_800_000_000, 0)
	seq := map[bool]uint32{true: 1000, false: 5000}
	segment := func(fromClient, syn bool, payload []byte) {
		clock = clock.Add(time.Millisecond)
		src, dst := []byte{10, 0, 0, 1}, []byte{10, 0, 0, 2}
		srcPort, dstPort := uint16(40000), uint16(443)
		if !fromClient {
			src, dst, srcPort, dstPort = dst, src, dstPort, srcPort
		}
		tcp := make([]byte, 20)
		binary.BigEndian.PutUint16(tcp[0:2], srcPort)
		binary.BigEndian.PutUint16(tcp[2:4], dstPort)
		binary.BigEndian.PutUint32(tcp[4:8], seq[fromClient])
		flags := byte(0x18)
		if syn {
			flags = 0x02
			// MSS, then NOP, NOP and a timestamp option.
			tcp = append(tcp, 2, 4, byte(mss>>8), byte(mss), 1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0)
			seq[fromClient]++
		}
		tcp[12] = byte(len(tcp)/4) << 4
		tcp[13] = flags
		seq[fromClient] += uint32(len(payload))
		ip := make([]byte, 20)
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:4], uint16(20+len(tcp)+len(payload)))
		ip[9] = 6
		copy(ip[12:16], src)
		copy(ip[16:20], dst)
		frame := append(append(ip, tcp...), payload...)
		record := make([]byte, 16)
		binary.LittleEndian.PutUint32(record[0:4], uint32(clock.Unix()))
		binary.LittleEndian.PutUint32(record[4:8], uint32(clock.Nanosecond()/1000))
		binary.LittleEndian.PutUint32(record[8:12], uint32(len(frame)))
		binary.LittleEndian.PutUint32(record[12:16], uint32(len(frame)))
		out.Write(record)
		out.Write(frame)
	}
	segment(true, true, nil)
	segment(false, true, nil)
	for _, item := range writes {
		// One large segment per write, as a capture with GRO shows it;
		// the reader splits it by the MSS again.
		segment(item.fromClient, false, item.data)
	}
	err := os.WriteFile(path, out.Bytes(), 0o644)
	if err != nil {
		t.Fatal(err)
	}
}

// testCertificate is made once: an RSA key takes a while to generate.
var testCertificate = sync.OnceValues(func() (*tls.Certificate, error) {
	return ptls.GenerateKeyPair(nil, nil, time.Now, "www.example.com")
})

// recordTLS runs a TLS 1.3 connection over a pipe in which the client sends
// the given writes after the handshake and the server answers each with
// reply bytes, and returns what crossed the wire.
func recordTLS(t *testing.T, serverName string, writes []int, reply int) []wireWrite {
	t.Helper()
	certificate, err := testCertificate()
	if err != nil {
		t.Fatal(err)
	}
	clientSide, serverSide := net.Pipe()
	wire := &wireLog{}
	server := tls.Server(&loggedConn{Conn: serverSide, log: wire}, &tls.Config{Certificates: []tls.Certificate{*certificate}, MinVersion: tls.VersionTLS13})
	client := tls.Client(&loggedConn{Conn: clientSide, log: wire, fromClient: true}, &tls.Config{ServerName: serverName, InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	done := make(chan error, 1)
	go func() {
		buffer := make([]byte, 1<<16)
		for range writes {
			_, readErr := server.Read(buffer)
			if readErr != nil {
				done <- readErr
				return
			}
			_, writeErr := server.Write(make([]byte, reply))
			if writeErr != nil {
				done <- writeErr
				return
			}
		}
		done <- nil
	}()
	buffer := make([]byte, 1<<16)
	for _, size := range writes {
		_, err = client.Write(make([]byte, size))
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.ReadFull(client, buffer[:reply])
		if err != nil {
			t.Fatal(err)
		}
	}
	err = <-done
	if err != nil {
		t.Fatal(err)
	}
	// Closing the pipe, not the TLS connections, keeps the close_notify
	// alerts out of the capture.
	clientSide.Close()
	serverSide.Close()
	return wire.writes
}

func TestFitReadsClientRecords(t *testing.T) {
	directory := t.TempDir()
	var paths []string
	for run := range 6 {
		path := filepath.Join(directory, "capture"+string(rune('a'+run))+".pcap")
		writePcap(t, path, recordTLS(t, "www.example.com", []int{90 + run, 400 + 10*run, 30}, 3000), 1460)
		paths = append(paths, path)
	}
	choose := selection{port: 443, sni: "www.example.com", limit: 1448}
	flows, err := choose.load(paths)
	if err != nil {
		t.Fatal(err)
	}
	if len(flows) != 6 {
		t.Fatalf("got %d flows, want 6", len(flows))
	}
	first := flows[0]
	if !first.tls13 || first.sni != "www.example.com" {
		t.Fatalf("tls13 %v sni %q", first.tls13, first.sni)
	}
	if first.up.limit != 1448 || first.down.limit != 1448 {
		t.Fatalf("segment limits %d %d, want 1448", first.up.limit, first.down.limit)
	}
	records := first.clientRecords()
	if len(records) != 3 || records[0] != 90 || records[1] != 400 || records[2] != 30 {
		t.Fatalf("client records %v, want [90 400 30]", records)
	}
	packets := first.packets()
	for _, size := range packets {
		if size > 1448 || size < -1448 {
			t.Fatalf("packet of %d bytes was not split by the MSS: %v", size, packets)
		}
	}
	if packets[0] != 90+tls13Overhead+5 {
		t.Fatalf("first packet %d, want the first record", packets[0])
	}
	var stdout, stderr bytes.Buffer
	err = fit(append([]string{"-sni", "www.example.com", "-format", "text"}, paths...), &stdout, &stderr)
	if err != nil {
		t.Fatal(err, stderr.String())
	}
	// Write 0 carries the 34-byte authentication request, so its padding
	// is the record less 34; the top of each range is exclusive.
	want := "stop=3\n0=56-62\n1=400-451\n2=30-30\n"
	if stdout.String() != want {
		t.Fatalf("scheme:\n%s\nwant:\n%s\n%s", stdout.String(), want, stderr.String())
	}
}

func TestCompareRuns(t *testing.T) {
	directory := t.TempDir()
	var real, test []string
	for run := range 4 {
		path := filepath.Join(directory, "real"+string(rune('a'+run))+".pcap")
		writePcap(t, path, recordTLS(t, "www.example.com", []int{90, 400}, 3000), 1460)
		real = append(real, path)
		path = filepath.Join(directory, "test"+string(rune('a'+run))+".pcap")
		writePcap(t, path, recordTLS(t, "www.example.com", []int{30, 1000}, 100), 1460)
		test = append(test, path)
	}
	var stdout bytes.Buffer
	err := compare([]string{"-real", strings.Join(real, ","), "-test", strings.Join(test, ","), "-packets", "6"}, &stdout)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "divergence of the test packets") {
		t.Fatalf("no divergence line:\n%s", stdout.String())
	}
	if divergence := packetDivergence(flowPackets(mustLoad(t, real), 6), flowPackets(mustLoad(t, real), 6), 6); divergence != 0 {
		t.Fatalf("divergence of a capture from itself is %f", divergence)
	}
}

func mustLoad(t *testing.T, paths []string) []*flow {
	t.Helper()
	choose := selection{port: 443, limit: 1448}
	flows, err := choose.load(paths)
	if err != nil {
		t.Fatal(err)
	}
	return flows
}
