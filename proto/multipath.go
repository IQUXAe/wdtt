package proto

import (
	"encoding/binary"
	"time"
)

const (
	// MultipathRelayChunk caps consecutive datagrams sent to one worker before
	// advancing round-robin, avoiding per-packet reordering inside TCP flows.
	MultipathRelayChunk = 64

	// PathFeedbackByte marks a non-pong 4-byte control message carrying the
	// worker's transport tier and smoothed RTT to the server scheduler.
	PathFeedbackByte byte = 0xFE

	maxFeedbackRTTMs = 65535
	minFastRTTSlack  = int64(15 * time.Millisecond)
	maxValidSample   = int64(30 * time.Second)
)

// PathTier ranks transport families so datagram UDP paths carry traffic first
// while TCP/TLS streams remain ready as a backup.
type PathTier uint8

const (
	PathTierUDP    PathTier = 0
	PathTierMasque PathTier = 1
	PathTierStream PathTier = 2
)

// PathTierFromKind classifies a worker path kind into a scheduling priority tier.
func PathTierFromKind(kind string) PathTier {
	switch kind {
	case "", "udp":
		return PathTierUDP
	case "h3", "h2":
		return PathTierMasque
	default:
		return PathTierStream
	}
}

// SmoothRTTNs computes a 3/4 + 1/4 EWMA RTT sample in nanoseconds.
func SmoothRTTNs(prevNs, sampleNs int64) int64 {
	if sampleNs <= 0 || sampleNs >= maxValidSample {
		return prevNs
	}
	if prevNs <= 0 {
		return sampleNs
	}
	return (prevNs*3 + sampleNs) / 4
}

// WithinFastRTT reports whether rttNs stays within 1.5x (or +15ms) of minRTTNs.
func WithinFastRTT(rttNs, minRTTNs int64) bool {
	if minRTTNs <= 0 || rttNs <= 0 {
		return true
	}
	limit := minRTTNs + minRTTNs/2
	if pad := minRTTNs + minFastRTTSlack; pad > limit {
		limit = pad
	}
	return rttNs <= limit
}

// AdvanceMultipathRR updates a chunked round-robin cursor shared by client and server.
func AdvanceMultipathRR(rrIndex, rrCount *int, offset, candidateIdx, total, chunk int) {
	if offset == 0 {
		*rrCount++
		if *rrCount >= chunk {
			*rrIndex = (candidateIdx + 1) % total
			*rrCount = 0
		}
		return
	}
	*rrIndex = candidateIdx
	*rrCount = 1
}

// EncodePathFeedback formats a 4-byte worker tier and RTT feedback message.
func EncodePathFeedback(tier PathTier, rttNs int64) []byte {
	rttMs := int64(0)
	if rttNs > 0 {
		rttMs = rttNs / int64(time.Millisecond)
		if rttMs > maxFeedbackRTTMs {
			rttMs = maxFeedbackRTTMs
		}
	}
	var msg [4]byte
	msg[0] = PathFeedbackByte
	msg[1] = byte(tier)
	binary.BigEndian.PutUint16(msg[2:4], uint16(rttMs))
	return msg[:]
}

// DecodePathFeedback parses a 4-byte worker feedback message produced by EncodePathFeedback.
func DecodePathFeedback(ctrl []byte) (PathTier, int64, bool) {
	if len(ctrl) != 4 || ctrl[0] != PathFeedbackByte {
		return 0, 0, false
	}
	tier := PathTier(ctrl[1])
	if tier > PathTierStream {
		tier = PathTierStream
	}
	rttNs := int64(binary.BigEndian.Uint16(ctrl[2:4])) * int64(time.Millisecond)
	return tier, rttNs, true
}
