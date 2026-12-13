package zro

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// UUIDv7 represents an RFC 9562 128-bit time-ordered identifier generated strictly client-side.
type UUIDv7 [16]byte

// NilUUID is permitted only on control frames (PING, PONG, CREDIT, etc.).
var NilUUID = UUIDv7{}

// ErrInvalidUUIDv7 is returned when a UUID does not conform to RFC 9562 version 7.
var ErrInvalidUUIDv7 = errors.New("zro: invalid RFC 9562 UUIDv7")

const (
	maxUUIDv7Ts48       uint64 = (uint64(1) << 48) - 1
	maxSyntheticDriftMs uint64 = 60_000
	csprngBufSize              = 4096
)

var lastTsAndSeq atomic.Uint64

type csprngBuf struct {
	buf [csprngBufSize]byte
	pos int
}

var csprngPool = sync.Pool{
	New: func() any {
		return &csprngBuf{pos: csprngBufSize}
	},
}

// cryptoRandUint64 draws 64 cryptographically secure random bits from a buffered crypto/rand pool.
func cryptoRandUint64() uint64 {
	b := csprngPool.Get().(*csprngBuf)
	if b.pos+8 > len(b.buf) {
		if _, err := rand.Read(b.buf[:]); err != nil {
			csprngPool.Put(b)
			panic("zro: crypto/rand failed: " + err.Error())
		}
		b.pos = 0
	}
	v := binary.LittleEndian.Uint64(b.buf[b.pos : b.pos+8])
	b.pos += 8
	csprngPool.Put(b)
	return v
}

// clampUUIDv7Timestamp converts a signed Unix millisecond timestamp into a valid 48-bit [1, 2^48-1] range.
func clampUUIDv7Timestamp(rawMs int64) uint64 {
	if rawMs <= 0 {
		return 1
	}
	ts := uint64(rawMs)
	if ts > maxUUIDv7Ts48 {
		return maxUUIDv7Ts48
	}
	return ts
}

// NewUUIDv7 generates a strictly monotonic, RFC 9562 compliant UUIDv7 using a buffered CSPRNG tail.
func NewUUIDv7() UUIDv7 {
	return newUUIDv7At(time.Now().UnixMilli(), &lastTsAndSeq)
}

func newUUIDv7At(rawMs int64, state *atomic.Uint64) UUIDv7 {
	nowMs := clampUUIDv7Timestamp(rawMs)

	var packed uint64
	for {
		prev := state.Load()
		prevTs := (prev >> 12) & maxUUIDv7Ts48
		prevSeq := prev & 0x0FFF

		var nextTs uint64
		var nextSeq uint64
		if nowMs > prevTs {
			nextTs = nowMs
			nextSeq = cryptoRandUint64() & 0x03FF
		} else if prevTs > nowMs+maxSyntheticDriftMs {
			// Guard against unbounded synthetic clock drift after large backward NTP jumps.
			nextTs = nowMs
			nextSeq = cryptoRandUint64() & 0x03FF
		} else if prevSeq < 0x0FFF {
			nextTs = prevTs
			nextSeq = prevSeq + 1
		} else if prevTs < maxUUIDv7Ts48 {
			nextTs = prevTs + 1
			nextSeq = 0
		} else {
			// Saturated at max 48-bit timestamp: stay valid (non-zero) and randomize sequence.
			nextTs = maxUUIDv7Ts48
			nextSeq = cryptoRandUint64() & 0x0FFF
		}

		next := (nextTs << 12) | (nextSeq & 0x0FFF)
		if state.CompareAndSwap(prev, next) {
			packed = next
			break
		}
	}

	tsMs := (packed >> 12) & maxUUIDv7Ts48
	seq12 := uint16(packed & 0x0FFF)
	randB := cryptoRandUint64()

	var u UUIDv7
	// 48-bit big-endian Unix ms timestamp
	u[0] = byte(tsMs >> 40)
	u[1] = byte(tsMs >> 32)
	u[2] = byte(tsMs >> 24)
	u[3] = byte(tsMs >> 16)
	u[4] = byte(tsMs >> 8)
	u[5] = byte(tsMs)
	// Version 7 + 12-bit monotonic sequence
	u[6] = 0x70 | byte((seq12>>8)&0x0F)
	u[7] = byte(seq12 & 0xFF)
	// Variant 0b10 + 62 CSPRNG random bits
	u[8] = 0x80 | byte((randB>>56)&0x3F)
	u[9] = byte(randB >> 48)
	u[10] = byte(randB >> 40)
	u[11] = byte(randB >> 32)
	u[12] = byte(randB >> 24)
	u[13] = byte(randB >> 16)
	u[14] = byte(randB >> 8)
	u[15] = byte(randB)
	return u
}

// IsValidV7 validates that u strictly conforms to RFC 9562 UUIDv7 with a non-zero timestamp.
func (u UUIDv7) IsValidV7() bool {
	hi := binary.BigEndian.Uint64(u[0:8])
	tsNonZero := (hi >> 16) != 0
	verOK := ((hi >> 12) & 0x0F) == 0x07
	varOK := (u[8] >> 6) == 0x02
	return tsNonZero && verOK && varOK
}

// TimestampMs returns the embedded 48-bit Unix epoch millisecond timestamp.
func (u UUIDv7) TimestampMs() uint64 {
	return binary.BigEndian.Uint64(u[0:8]) >> 16
}

// String formats u in canonical hyphenated UUID form.
func (u UUIDv7) String() string {
	var buf [36]byte
	hex.Encode(buf[0:8], u[0:4])
	buf[8] = '-'
	hex.Encode(buf[9:13], u[4:6])
	buf[13] = '-'
	hex.Encode(buf[14:18], u[6:8])
	buf[18] = '-'
	hex.Encode(buf[19:23], u[8:10])
	buf[23] = '-'
	hex.Encode(buf[24:36], u[10:16])
	return string(buf[:])
}

// ParseUUIDv7 parses a strict canonical 36-char hyphenated (8-4-4-4-12) or 32-char hex UUIDv7 string.
func ParseUUIDv7(s string) (UUIDv7, error) {
	var clean [32]byte
	switch len(s) {
	case 36:
		if s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
			return NilUUID, ErrInvalidUUIDv7
		}
		copy(clean[0:8], s[0:8])
		copy(clean[8:12], s[9:13])
		copy(clean[12:16], s[14:18])
		copy(clean[16:20], s[19:23])
		copy(clean[20:32], s[24:36])
	case 32:
		copy(clean[:], s)
	default:
		return NilUUID, ErrInvalidUUIDv7
	}
	var u UUIDv7
	if _, err := hex.Decode(u[:], clean[:]); err != nil {
		return NilUUID, fmt.Errorf("%w: %v", ErrInvalidUUIDv7, err)
	}
	if !u.IsValidV7() {
		return NilUUID, ErrInvalidUUIDv7
	}
	return u, nil
}
