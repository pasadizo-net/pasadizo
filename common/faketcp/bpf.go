package faketcp

import "golang.org/x/net/bpf"

// portFilter is a classic BPF program that passes the TCP segments from
// srcPort to dstPort, and ignores a port that is zero. An IPv4 raw socket
// filters the packet from its IP header, an IPv6 one from its TCP header.
func portFilter(ipv6 bool, srcPort, dstPort uint16) []bpf.Instruction {
	const (
		accept = 0x40000
		reject = 0
	)
	var load func(offset uint32) bpf.Instruction
	var program []bpf.Instruction
	if ipv6 {
		load = func(offset uint32) bpf.Instruction { return bpf.LoadAbsolute{Off: offset, Size: 2} }
	} else {
		// X = the length of the IP header.
		program = append(program, bpf.LoadMemShift{Off: 0})
		load = func(offset uint32) bpf.Instruction { return bpf.LoadIndirect{Off: offset, Size: 2} }
	}
	type check struct {
		offset uint32
		port   uint16
	}
	var checks []check
	if srcPort != 0 {
		checks = append(checks, check{0, srcPort})
	}
	if dstPort != 0 {
		checks = append(checks, check{2, dstPort})
	}
	for i, c := range checks {
		remaining := len(checks) - i - 1
		program = append(program,
			load(c.offset),
			// On a mismatch, skip the remaining checks (two instructions
			// each) and the accept.
			bpf.JumpIf{Cond: bpf.JumpEqual, Val: uint32(c.port), SkipFalse: uint8(remaining*2 + 1)},
		)
	}
	return append(program, bpf.RetConstant{Val: accept}, bpf.RetConstant{Val: reject})
}
