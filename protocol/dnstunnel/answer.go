package dnstunnel

import (
	"encoding/binary"
	"slices"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/net/dns/dnsmessage"
)

// How an answer carries its payload, by the type of the question:
//
//	TXT    one record of character-strings that hold the payload as is (dnstt)
//	CNAME  one record whose target name carries the payload like a query name
//	A      up to len(firstOctets) records; AAAA up to 256 records
//
// An A or AAAA record holds an index and then the next bytes of a stream that
// is a 16-bit length, the payload and zeros to the end. Resolvers may reorder
// the records of a set, and the index puts them back in order. The index is
// the first octet of an A address, taken from public unicast first octets
// only, and the second byte of an AAAA address, after a first byte in
// 2000::/3: resolvers that strip private answers (DNS rebinding protection)
// keep them.
const (
	answerTTL = 60

	headerLength      = 12
	questionFixed     = 4  // type and class after the name
	optLength         = 11 // root name, type, class, TTL, empty RDATA
	recordFixed       = 10 // type, class, TTL, RDATA length
	compressedName    = 2  // the owner name of an answer points at the question
	txtStringLimit    = 255
	streamLength      = 2
	aaaaFirstByte     = 0x2a
	aaaaHeaderLength  = 2
	aHeaderLength     = 1
	maxAAAARecords    = 256
	defaultUDPSize    = 1232
	minUDPSize        = 512
	maxUDPSize        = 4096
	minAnswerCapacity = downFragmentHeader + 1
)

// firstOctets are the public unicast first octets of IPv4: not 0, 10, 100
// (shared address space), 127, 169 (link local), 172, 192 (private and
// special), 198 (benchmarking) or 224 and above.
var firstOctets = func() []byte {
	var octets []byte
	for octet := 1; octet < 224; octet++ {
		switch octet {
		case 10, 100, 127, 169, 172, 192, 198:
			continue
		}
		octets = append(octets, byte(octet))
	}
	return octets
}()

var aIndex = func() [256]int {
	var index [256]int
	for i := range index {
		index[i] = -1
	}
	for i, octet := range firstOctets {
		index[octet] = i
	}
	return index
}()

var recordTypeNames = map[string]dnsmessage.Type{
	"TXT":   dnsmessage.TypeTXT,
	"A":     dnsmessage.TypeA,
	"AAAA":  dnsmessage.TypeAAAA,
	"CNAME": dnsmessage.TypeCNAME,
}

// parseRecordTypes reads a list of record type names, or returns defaults when
// the list is empty.
func parseRecordTypes(names []string, defaults []dnsmessage.Type) ([]dnsmessage.Type, error) {
	if len(names) == 0 {
		return defaults, nil
	}
	types := make([]dnsmessage.Type, 0, len(names))
	for _, name := range names {
		recordType, ok := recordTypeNames[strings.ToUpper(name)]
		if !ok {
			return nil, E.New("unknown record type: ", name, "; use TXT, A, AAAA or CNAME")
		}
		if !slices.Contains(types, recordType) {
			types = append(types, recordType)
		}
	}
	return types, nil
}

// nameWireLength is the length of a name on the wire, without compression.
func nameWireLength(name dnsmessage.Name) int {
	if name.Length == 0 {
		return 1
	}
	return int(name.Length) + 1
}

// answerCapacity is the most payload bytes that an answer of recordType to a
// question for name carries within a message of size bytes, with an OPT
// record when edns is set.
func answerCapacity(recordType dnsmessage.Type, name dnsmessage.Name, size int, edns bool, codec *nameCodec) int {
	room := size - headerLength - nameWireLength(name) - questionFixed
	if edns {
		room -= optLength
	}
	room -= compressedName + recordFixed
	if room <= 0 {
		return 0
	}
	switch recordType {
	case dnsmessage.TypeTXT:
		// n bytes take ceil(n/255) length bytes.
		lengths := (room + txtStringLimit) / (txtStringLimit + 1)
		return max(room-lengths, 0)
	case dnsmessage.TypeCNAME:
		// The target, without the domain, in text form; one more byte on the
		// wire than in text without the final dot, and a final dot.
		return codec.capacityFor(room - 2)
	case dnsmessage.TypeA:
		return streamCapacity(room, 4, aHeaderLength, len(firstOctets))
	case dnsmessage.TypeAAAA:
		return streamCapacity(room, 16, aaaaHeaderLength, maxAAAARecords)
	}
	return 0
}

func streamCapacity(room int, dataLength int, headerLength int, maxRecords int) int {
	// Each record after the first repeats the owner name and the fixed part.
	records := min((room+compressedName+recordFixed)/(compressedName+recordFixed+dataLength), maxRecords)
	return max(records*(dataLength-headerLength)-streamLength, 0)
}

// answerRecords returns the answer records that carry payload, which must fit
// the capacity of the answer.
func answerRecords(question dnsmessage.Question, payload []byte, codec *nameCodec) ([]dnsmessage.Resource, error) {
	header := dnsmessage.ResourceHeader{
		Name:  question.Name,
		Type:  question.Type,
		Class: dnsmessage.ClassINET,
		TTL:   answerTTL,
	}
	switch question.Type {
	case dnsmessage.TypeTXT:
		var txt []string
		for len(payload) > 0 {
			n := min(len(payload), txtStringLimit)
			txt = append(txt, string(payload[:n]))
			payload = payload[n:]
		}
		if len(txt) == 0 {
			txt = []string{""}
		}
		return []dnsmessage.Resource{{Header: header, Body: &dnsmessage.TXTResource{TXT: txt}}}, nil
	case dnsmessage.TypeCNAME:
		target, err := codec.encode(payload)
		if err != nil {
			return nil, err
		}
		return []dnsmessage.Resource{{Header: header, Body: &dnsmessage.CNAMEResource{CNAME: target}}}, nil
	case dnsmessage.TypeA:
		chunks := streamChunks(payload, 4-aHeaderLength)
		if len(chunks) > len(firstOctets) {
			return nil, E.New("payload of ", len(payload), " bytes needs more than ", len(firstOctets), " A records")
		}
		records := make([]dnsmessage.Resource, 0, len(chunks))
		for i, chunk := range chunks {
			var address [4]byte
			address[0] = firstOctets[i]
			copy(address[aHeaderLength:], chunk)
			records = append(records, dnsmessage.Resource{Header: header, Body: &dnsmessage.AResource{A: address}})
		}
		return records, nil
	case dnsmessage.TypeAAAA:
		chunks := streamChunks(payload, 16-aaaaHeaderLength)
		if len(chunks) > maxAAAARecords {
			return nil, E.New("payload of ", len(payload), " bytes needs more than ", maxAAAARecords, " AAAA records")
		}
		records := make([]dnsmessage.Resource, 0, len(chunks))
		for i, chunk := range chunks {
			var address [16]byte
			address[0] = aaaaFirstByte
			address[1] = byte(i)
			copy(address[aaaaHeaderLength:], chunk)
			records = append(records, dnsmessage.Resource{Header: header, Body: &dnsmessage.AAAAResource{AAAA: address}})
		}
		return records, nil
	}
	return nil, E.New("unsupported record type ", question.Type)
}

// streamChunks splits the length-prefixed payload into chunks of size bytes,
// the last one padded with zeros.
func streamChunks(payload []byte, size int) [][]byte {
	stream := binary.BigEndian.AppendUint16(make([]byte, 0, streamLength+len(payload)), uint16(len(payload)))
	stream = append(stream, payload...)
	if rest := len(stream) % size; rest != 0 {
		stream = append(stream, make([]byte, size-rest)...)
	}
	chunks := make([][]byte, 0, len(stream)/size)
	for len(stream) > 0 {
		chunks = append(chunks, stream[:size])
		stream = stream[size:]
	}
	return chunks
}

// answerPayload takes the payload out of the answer records of a response to
// a question of questionType. It reports false when the records are not a
// tunnel answer.
func answerPayload(questionType dnsmessage.Type, answers []dnsmessage.Resource, codec *nameCodec) ([]byte, bool) {
	switch questionType {
	case dnsmessage.TypeTXT:
		for _, answer := range answers {
			txt, ok := answer.Body.(*dnsmessage.TXTResource)
			if !ok || !codec.inZone(answer.Header.Name) {
				continue
			}
			var payload []byte
			for _, s := range txt.TXT {
				payload = append(payload, s...)
			}
			return payload, true
		}
	case dnsmessage.TypeCNAME:
		for _, answer := range answers {
			cname, ok := answer.Body.(*dnsmessage.CNAMEResource)
			if !ok || !codec.inZone(answer.Header.Name) {
				continue
			}
			return codec.decode(cname.CNAME)
		}
	case dnsmessage.TypeA, dnsmessage.TypeAAAA:
		var chunks [][]byte
		for _, answer := range answers {
			if !codec.inZone(answer.Header.Name) {
				continue
			}
			var index int
			var chunk []byte
			switch body := answer.Body.(type) {
			case *dnsmessage.AResource:
				if questionType != dnsmessage.TypeA {
					continue
				}
				index = aIndex[body.A[0]]
				chunk = body.A[aHeaderLength:]
			case *dnsmessage.AAAAResource:
				if questionType != dnsmessage.TypeAAAA || body.AAAA[0] != aaaaFirstByte {
					continue
				}
				index = int(body.AAAA[1])
				chunk = body.AAAA[aaaaHeaderLength:]
			default:
				continue
			}
			if index < 0 {
				return nil, false
			}
			for len(chunks) <= index {
				chunks = append(chunks, nil)
			}
			if chunks[index] != nil {
				return nil, false
			}
			chunks[index] = chunk
		}
		var stream []byte
		for _, chunk := range chunks {
			if chunk == nil {
				return nil, false
			}
			stream = append(stream, chunk...)
		}
		if len(stream) < streamLength {
			return nil, false
		}
		n := int(binary.BigEndian.Uint16(stream))
		if streamLength+n > len(stream) {
			return nil, false
		}
		return stream[streamLength : streamLength+n], true
	}
	return nil, false
}
