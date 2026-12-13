package zro

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"time"
)

const (
	// HeaderLen is the fixed 48-byte ZROv1 wire header length (fits inside 1 CPU cache line).
	HeaderLen = 48
	// MaxFrameBodyLen is the maximum single-frame body size (64 KiB).
	MaxFrameBodyLen = 64 * 1024
	// MaxChunkedPayloadLen is the maximum logical payload size supported via auto-chunking (16 MiB).
	MaxChunkedPayloadLen = 16 * 1024 * 1024
	// ChunkMetaOverheadLen is the encoded byte length of [ext_len:2][tag:1][vlen:2][ChunkMeta:16].
	ChunkMetaOverheadLen = 21
	// MaxChunkPayloadLen is the maximum payload bytes per chunk frame (65,515 bytes).
	MaxChunkPayloadLen = MaxFrameBodyLen - ChunkMetaOverheadLen
	// MaxChunks is the maximum number of chunks allowed for a single logical message.
	MaxChunks = 257
	// BatchEntryHeaderLen is the 32-byte per-entry header inside OpPubBatch.
	BatchEntryHeaderLen = 32
)

const (
	extTagDelayMs     uint8 = 0x01
	extTagTtlMs       uint8 = 0x02
	extTagDedupID     uint8 = 0x03
	extTagChunkMeta   uint8 = 0x04
	extTagCompression   uint8 = 0x05
	extTagCustomKV      uint8 = 0x06
	extTagOriginCluster uint8 = 0x07
)

const originClusterExtLen = 9 // [ext_len:2][tag:1][vlen:2][cluster_id:4]

var (
	magicBytes      = [2]byte{'Z', 'R'}
	castagnoliTable = crc32.MakeTable(crc32.Castagnoli)
)

func updateCRC32C(c uint32, b []byte) uint32 {
	return crc32.Update(c, castagnoliTable, b)
}

var (

	ErrIncompleteFrame      = errors.New("zro: incomplete frame")
	ErrInvalidMagic         = errors.New("zro: invalid magic bytes")
	ErrUnknownOpcode        = errors.New("zro: unknown opcode")
	ErrCRCMismatch          = errors.New("zro: CRC32C checksum mismatch")
	ErrBodyTooLarge         = errors.New("zro: body exceeds 64 KiB single-frame limit")
	ErrPayloadTooLarge      = errors.New("zro: payload exceeds 16 MiB auto-chunked limit")
	ErrMalformedExtHeaders  = errors.New("zro: malformed extended headers")
	ErrInvalidUpdate        = errors.New("zro: update must specify at least one field mutation")
	ErrInvalidDelay         = errors.New("zro: delay must not be negative")
	ErrConnectionBroken     = errors.New("zro: connection is broken due to protocol/timeout desync; reconnect required")
	ErrDeliveryBufferFull   = errors.New("zro: buffered delivery queue limit exceeded")
	ErrReassemblyBufferFull = errors.New("zro: chunk reassembly buffer limit exceeded")
)

// Opcode identifies a ZROv1 wire command (6-bit value).
type Opcode uint8

const (
	OpPing               Opcode = 0x01
	OpPong               Opcode = 0x02
	OpRegSubject         Opcode = 0x03
	OpRegSubjectAck      Opcode = 0x04
	OpPub                Opcode = 0x05
	OpPubBatch           Opcode = 0x06
	OpSub                Opcode = 0x07
	OpUnsub              Opcode = 0x08
	OpDeliver            Opcode = 0x09
	OpAck                Opcode = 0x0A
	OpNack               Opcode = 0x0B
	OpTerm               Opcode = 0x0C
	OpCredit             Opcode = 0x0D
	OpCancel             Opcode = 0x0E
	OpCancelAck          Opcode = 0x0F
	OpCancelNotify       Opcode = 0x10
	OpUpdate             Opcode = 0x11
	OpUpdateAck          Opcode = 0x12
	OpPubAck             Opcode = 0x13
	OpClusterTopology    Opcode = 0x14
	OpClusterTopologyAck Opcode = 0x15
	OpNotLeader          Opcode = 0x16
	OpAuth               Opcode = 0x17
	OpAuthAck            Opcode = 0x18
	OpError              Opcode = 0x3F
)

func (op Opcode) isValid() bool {
	return (op >= OpPing && op <= OpAuthAck) || op == OpError
}

func (op Opcode) requiresUUIDv7() bool {
	switch op {
	case OpPub, OpPubBatch, OpDeliver, OpAck, OpNack, OpTerm,
		OpCancel, OpCancelAck, OpCancelNotify, OpUpdate, OpUpdateAck, OpPubAck:
		return true
	default:
		return false
	}
}

// DeliveryTier selects Tier 0 Ephemeral, Tier 1 Local WAL, or Tier 2 Multi-Raft Quorum.
type DeliveryTier uint8

const (
	TierPolicyDefault DeliveryTier = 0
	TierEphemeral     DeliveryTier = 1
	TierLocalWAL      DeliveryTier = 2
	TierQuorum        DeliveryTier = 3
)

// DeliveryCategory specifies Broadcast (0), OneToOne (1), or MaxConsumers (N).
type DeliveryCategory uint32

const (
	CategoryBroadcast DeliveryCategory = 0
	CategoryOneToOne  DeliveryCategory = 1
)

// MaxConsumers returns a DeliveryCategory capping delivery to at most n unique consumers.
func MaxConsumers(n uint32) DeliveryCategory {
	return DeliveryCategory(n)
}

// FrameFlags encodes Tier (bits 0..1), Priority (bits 2..4), HAS_EXT (5), CHUNKED (6), CRC_EN (7).
type FrameFlags uint8

const (
	flagHasExt  FrameFlags = 1 << 5
	flagChunked FrameFlags = 1 << 6
	flagCRCEn   FrameFlags = 1 << 7
)

func MakeFlags(tier DeliveryTier, priority uint8, crcEnabled bool) FrameFlags {
	if priority > 7 {
		priority = 7
	}
	f := FrameFlags(uint8(tier)&0x03) | FrameFlags((priority&0x07)<<2)
	if crcEnabled {
		f |= flagCRCEn
	}
	return f
}

func (f FrameFlags) Tier() DeliveryTier { return DeliveryTier(f & 0x03) }
func (f FrameFlags) Priority() uint8    { return uint8((f >> 2) & 0x07) }
func (f FrameFlags) HasExt() bool       { return (f & flagHasExt) != 0 }
func (f FrameFlags) Chunked() bool      { return (f & flagChunked) != 0 }
func (f FrameFlags) CRCEnabled() bool   { return (f & flagCRCEn) != 0 }

// ChunkMeta is the 16-byte metadata carried by every chunk of an auto-chunked payload.
type ChunkMeta struct {
	TransferID  uint64
	ChunkIdx    uint16
	TotalChunks uint16
	TotalLen    uint32
}

// encodeChunkMetaExt encodes a complete extended header block (21 bytes) containing only ChunkMeta.
func encodeChunkMetaExt(meta ChunkMeta, dst []byte) int {
	// ext_len = 19 (tag:1 + vlen:2 + ChunkMeta:16)
	binary.LittleEndian.PutUint16(dst[0:2], 19)
	dst[2] = extTagChunkMeta
	binary.LittleEndian.PutUint16(dst[3:5], 16)
	binary.LittleEndian.PutUint64(dst[5:13], meta.TransferID)
	binary.LittleEndian.PutUint16(dst[13:15], meta.ChunkIdx)
	binary.LittleEndian.PutUint16(dst[15:17], meta.TotalChunks)
	binary.LittleEndian.PutUint32(dst[17:21], meta.TotalLen)
	return ChunkMetaOverheadLen
}

// parseChunkMetaFromExt scans raw TLV bytes (after ext_len) for ChunkMeta.
func parseChunkMetaFromExt(extRaw []byte) (ChunkMeta, bool, error) {
	pos := 0
	for pos < len(extRaw) {
		if pos+3 > len(extRaw) {
			return ChunkMeta{}, false, ErrMalformedExtHeaders
		}
		tag := extRaw[pos]
		vlen := int(binary.LittleEndian.Uint16(extRaw[pos+1 : pos+3]))
		pos += 3
		if pos+vlen > len(extRaw) {
			return ChunkMeta{}, false, ErrMalformedExtHeaders
		}
		val := extRaw[pos : pos+vlen]
		pos += vlen
		if tag == extTagChunkMeta {
			if len(val) != 16 {
				return ChunkMeta{}, false, ErrMalformedExtHeaders
			}
			return ChunkMeta{
				TransferID:  binary.LittleEndian.Uint64(val[0:8]),
				ChunkIdx:    binary.LittleEndian.Uint16(val[8:10]),
				TotalChunks: binary.LittleEndian.Uint16(val[10:12]),
				TotalLen:    binary.LittleEndian.Uint32(val[12:16]),
			}, true, nil
		}
	}
	return ChunkMeta{}, false, nil
}

// encodeOriginClusterExt encodes a 9-byte extended header block carrying OriginClusterId.
func encodeOriginClusterExt(clusterID uint32, dst []byte) int {
	// ext_len = 7 (tag:1 + vlen:2 + u32:4)
	binary.LittleEndian.PutUint16(dst[0:2], 7)
	dst[2] = extTagOriginCluster
	binary.LittleEndian.PutUint16(dst[3:5], 4)
	binary.LittleEndian.PutUint32(dst[5:9], clusterID)
	return originClusterExtLen
}

// parseOriginClusterFromExt scans raw TLV bytes (after ext_len) for OriginClusterId.
func parseOriginClusterFromExt(extRaw []byte) (uint32, bool, error) {
	pos := 0
	for pos < len(extRaw) {
		if pos+3 > len(extRaw) {
			return 0, false, ErrMalformedExtHeaders
		}
		tag := extRaw[pos]
		vlen := int(binary.LittleEndian.Uint16(extRaw[pos+1 : pos+3]))
		pos += 3
		if pos+vlen > len(extRaw) {
			return 0, false, ErrMalformedExtHeaders
		}
		val := extRaw[pos : pos+vlen]
		pos += vlen
		if tag == extTagOriginCluster {
			if len(val) != 4 {
				return 0, false, ErrMalformedExtHeaders
			}
			return binary.LittleEndian.Uint32(val[0:4]), true, nil
		}
	}
	return 0, false, nil
}

// BatchMessage represents one message entry to be published in a PUB_BATCH frame.
type BatchMessage struct {
	Payload     []byte
	Category    DeliveryCategory
	DeliverAtMs uint64
	Delay       time.Duration
	MsgUUID     UUIDv7
}

// CancelStatus represents the broker outcome packed in OpCancelAck.
type CancelStatus uint8

const (
	CancelCancelled          CancelStatus = 0
	CancelCancelledRemaining CancelStatus = 1
	CancelAlreadyDelivered   CancelStatus = 2
	CancelAlreadyCancelled   CancelStatus = 3
	CancelNotFound           CancelStatus = 4
)

type CancelAckInfo struct {
	Status           CancelStatus
	AlreadyDelivered uint32
}

func unpackCancelAck(aux uint32) CancelAckInfo {
	return CancelAckInfo{
		Status:           CancelStatus(aux >> 24),
		AlreadyDelivered: aux & 0x00FF_FFFF,
	}
}

// UpdateMask specifies which fields of a pending/scheduled message to mutate on OpUpdate.
type UpdateMask uint32

const (
	UpdateDeliverAt         UpdateMask = 1 << 0
	UpdatePayload           UpdateMask = 1 << 1
	UpdateCategory          UpdateMask = 1 << 2
	UpdatePriority          UpdateMask = 1 << 3
	UpdateIfUndeliveredOnly UpdateMask = 1 << 4
)

const updateMutationBits UpdateMask = UpdateDeliverAt | UpdatePayload | UpdateCategory | UpdatePriority

// UpdateStatus represents the broker outcome packed in OpUpdateAck.
type UpdateStatus uint8

const (
	UpdateUpdated                    UpdateStatus = 0
	UpdateUpdatedRemaining           UpdateStatus = 1
	UpdateRejectedPartiallyDelivered UpdateStatus = 2
	UpdateAlreadyDelivered           UpdateStatus = 3
	UpdateAlreadyCancelled           UpdateStatus = 4
	UpdateNotFound                   UpdateStatus = 5
)

type UpdateAckInfo struct {
	Status           UpdateStatus
	AlreadyDelivered uint32
}

func unpackUpdateAck(aux uint32) UpdateAckInfo {
	return UpdateAckInfo{
		Status:           UpdateStatus(aux >> 24),
		AlreadyDelivered: aux & 0x00FF_FFFF,
	}
}

// FrameHeader is the 48-byte fixed ZROv1 wire header.
type FrameHeader struct {
	Opcode       Opcode
	Flags        FrameFlags
	SubjectID    uint32
	MsgUUID      UUIDv7
	DeliverAtMs  uint64
	MaxConsumers uint32
	BodyLen      uint32
	Aux          uint32
	CRC32C       uint32
}

// encodeFrame writes header + payload directly into dst (must be >= HeaderLen + len(payload)).
func encodeFrame(hdr FrameHeader, payload []byte, dst []byte) (int, error) {
	return encodeFrameWithExt(hdr, nil, payload, dst)
}

// encodeFrameWithExt writes header + optional pre-encoded ext block (including 2-byte ext_len) + payload into dst.
func encodeFrameWithExt(hdr FrameHeader, extBlock []byte, payload []byte, dst []byte) (int, error) {
	if !hdr.Opcode.isValid() {
		return 0, ErrUnknownOpcode
	}
	bodyLen := len(extBlock) + len(payload)
	if bodyLen > MaxFrameBodyLen {
		return 0, ErrBodyTooLarge
	}
	if hdr.Opcode.requiresUUIDv7() && !hdr.MsgUUID.IsValidV7() {
		return 0, ErrInvalidUUIDv7
	}
	if hdr.Opcode == OpUpdate && (UpdateMask(hdr.Aux)&updateMutationBits) == 0 {
		return 0, ErrInvalidUpdate
	}
	total := HeaderLen + bodyLen
	if len(dst) < total {
		return 0, fmt.Errorf("zro: buffer too small (%d < %d)", len(dst), total)
	}

	flags := hdr.Flags
	if len(extBlock) > 0 {
		flags |= flagHasExt
	} else {
		flags &^= flagHasExt
	}

	dst[0] = magicBytes[0]
	dst[1] = magicBytes[1]
	dst[2] = byte(hdr.Opcode) & 0x3F // version 0 (v1) in top 2 bits
	dst[3] = byte(flags)
	binary.LittleEndian.PutUint32(dst[4:8], hdr.SubjectID)
	copy(dst[8:24], hdr.MsgUUID[:])
	binary.LittleEndian.PutUint64(dst[24:32], hdr.DeliverAtMs)
	binary.LittleEndian.PutUint32(dst[32:36], hdr.MaxConsumers)
	binary.LittleEndian.PutUint32(dst[36:40], uint32(bodyLen))
	binary.LittleEndian.PutUint32(dst[40:44], hdr.Aux)
	binary.LittleEndian.PutUint32(dst[44:48], 0)

	pos := HeaderLen
	if len(extBlock) > 0 {
		copy(dst[pos:pos+len(extBlock)], extBlock)
		pos += len(extBlock)
	}
	if len(payload) > 0 {
		copy(dst[pos:pos+len(payload)], payload)
	}

	if flags.CRCEnabled() {
		c := crc32.Checksum(dst[0:44], castagnoliTable)
		if bodyLen > 0 {
			c = crc32.Update(c, castagnoliTable, dst[HeaderLen:total])
		}
		binary.LittleEndian.PutUint32(dst[44:48], c)
	}

	return total, nil
}

// decodeFrame decodes one ZROv1 frame from buf, returning header, payload slice, and bytes consumed.
func decodeFrame(buf []byte) (FrameHeader, []byte, int, error) {
	hdr, _, payload, consumed, err := decodeFrameWithExt(buf)
	return hdr, payload, consumed, err
}

// decodeFrameWithExt decodes one ZROv1 frame from buf, returning header, raw ext TLV slice, payload slice, and bytes consumed.
func decodeFrameWithExt(buf []byte) (FrameHeader, []byte, []byte, int, error) {
	if len(buf) < HeaderLen {
		return FrameHeader{}, nil, nil, 0, ErrIncompleteFrame
	}
	if buf[0] != magicBytes[0] || buf[1] != magicBytes[1] {
		return FrameHeader{}, nil, nil, 0, ErrInvalidMagic
	}
	if (buf[2] >> 6) != 0 {
		return FrameHeader{}, nil, nil, 0, fmt.Errorf("zro: unsupported protocol version %d", buf[2]>>6)
	}

	var hdr FrameHeader
	hdr.Opcode = Opcode(buf[2] & 0x3F)
	if !hdr.Opcode.isValid() {
		return FrameHeader{}, nil, nil, 0, ErrUnknownOpcode
	}
	hdr.Flags = FrameFlags(buf[3])
	hdr.SubjectID = binary.LittleEndian.Uint32(buf[4:8])
	copy(hdr.MsgUUID[:], buf[8:24])
	hdr.DeliverAtMs = binary.LittleEndian.Uint64(buf[24:32])
	hdr.MaxConsumers = binary.LittleEndian.Uint32(buf[32:36])
	hdr.BodyLen = binary.LittleEndian.Uint32(buf[36:40])
	hdr.Aux = binary.LittleEndian.Uint32(buf[40:44])
	hdr.CRC32C = binary.LittleEndian.Uint32(buf[44:48])

	if hdr.BodyLen > MaxFrameBodyLen {
		return FrameHeader{}, nil, nil, 0, ErrBodyTooLarge
	}
	total := HeaderLen + int(hdr.BodyLen)
	if len(buf) < total {
		return FrameHeader{}, nil, nil, 0, ErrIncompleteFrame
	}

	if hdr.Opcode.requiresUUIDv7() && !hdr.MsgUUID.IsValidV7() {
		return FrameHeader{}, nil, nil, 0, ErrInvalidUUIDv7
	}
	if hdr.Opcode == OpUpdate && (UpdateMask(hdr.Aux)&updateMutationBits) == 0 {
		return FrameHeader{}, nil, nil, 0, ErrInvalidUpdate
	}

	body := buf[HeaderLen:total]
	if hdr.Flags.CRCEnabled() {
		c := crc32.Checksum(buf[0:44], castagnoliTable)
		if len(body) > 0 {
			c = crc32.Update(c, castagnoliTable, body)
		}
		if c != hdr.CRC32C {
			return FrameHeader{}, nil, nil, 0, ErrCRCMismatch
		}
	}

	var extRaw []byte
	payload := body
	if hdr.Flags.HasExt() {
		if len(body) < 2 {
			return FrameHeader{}, nil, nil, 0, ErrMalformedExtHeaders
		}
		extLen := int(binary.LittleEndian.Uint16(body[0:2]))
		if len(body) < 2+extLen {
			return FrameHeader{}, nil, nil, 0, ErrMalformedExtHeaders
		}
		extRaw = body[2 : 2+extLen]
		payload = body[2+extLen:]
	}

	return hdr, extRaw, payload, total, nil
}

// PartitionForSubject maps any UTF-8 subject deterministically to 0..numPartitions
// using the exact same FNV-1a + Google Jump Consistent Hash as `zro-cluster`.
func PartitionForSubject(subject string, numPartitions uint16) uint16 {
	if numPartitions <= 1 {
		return 0
	}
	var hash uint64 = 0xcbf29ce484222325
	for i := 0; i < len(subject); i++ {
		hash ^= uint64(subject[i])
		hash *= 0x00000100000001B3
	}
	var b int64 = -1
	var j int64 = 0
	nb := int64(numPartitions)
	key := hash
	for j < nb {
		b = j
		key = key*2862933555777941757 + 1
		j = int64(float64(b+1) * (float64(uint64(1)<<31) / float64((key>>33)+1)))
	}
	return uint16(b)
}

// NodeInfo describes one broker node in a Multi-Raft cluster topology snapshot.
type NodeInfo struct {
	NodeID     uint32
	ClientAddr string
}

// PartitionInfo describes the leader & term for one Partition Raft Group.
type PartitionInfo struct {
	PartitionID uint16
	LeaderID    uint32
	Term        uint64
}

// TopologySnapshot is the decoded cluster placement map returned by OpClusterTopologyAck.
type TopologySnapshot struct {
	SelfNodeID    uint32
	NumPartitions uint16
	Nodes         []NodeInfo
	Partitions    []PartitionInfo
}

// LeaderFor returns `(leaderNodeID, leaderClientAddr, ok)` for partitionID.
// Matches by PartitionInfo.PartitionID so sparse or out-of-order partition slices route accurately.
func (t *TopologySnapshot) LeaderFor(partitionID uint16) (uint32, string, bool) {
	if t == nil {
		return 0, "", false
	}
	var leaderID uint32
	// Fast path when partitionID aligns with index.
	if int(partitionID) < len(t.Partitions) && t.Partitions[partitionID].PartitionID == partitionID {
		leaderID = t.Partitions[partitionID].LeaderID
	} else {
		for _, p := range t.Partitions {
			if p.PartitionID == partitionID {
				leaderID = p.LeaderID
				break
			}
		}
	}
	if leaderID == 0 {
		return 0, "", false
	}
	for _, n := range t.Nodes {
		if n.NodeID == leaderID {
			return leaderID, n.ClientAddr, true
		}
	}
	return 0, "", false
}

// maxPartitionTerm returns the highest Raft term across all partitions in the snapshot.
func (t *TopologySnapshot) maxPartitionTerm() uint64 {
	if t == nil {
		return 0
	}
	var maxT uint64
	for _, p := range t.Partitions {
		if p.Term > maxT {
			maxT = p.Term
		}
	}
	return maxT
}

func decodeTopology(src []byte) (*TopologySnapshot, error) {
	if len(src) < 8 {
		return nil, errors.New("zro: truncated topology")
	}
	snap := &TopologySnapshot{
		SelfNodeID:    binary.LittleEndian.Uint32(src[0:4]),
		NumPartitions: binary.LittleEndian.Uint16(src[4:6]),
	}
	nodeCount := int(binary.LittleEndian.Uint16(src[6:8]))
	pos := 8
	snap.Nodes = make([]NodeInfo, 0, nodeCount)
	for i := 0; i < nodeCount; i++ {
		if pos+6 > len(src) {
			return nil, errors.New("zro: truncated topology node")
		}
		nid := binary.LittleEndian.Uint32(src[pos : pos+4])
		alen := int(binary.LittleEndian.Uint16(src[pos+4 : pos+6]))
		pos += 6
		if pos+alen > len(src) {
			return nil, errors.New("zro: truncated topology addr")
		}
		addr := string(src[pos : pos+alen])
		pos += alen
		snap.Nodes = append(snap.Nodes, NodeInfo{NodeID: nid, ClientAddr: addr})
	}
	if pos+2 > len(src) {
		return nil, errors.New("zro: truncated partition count")
	}
	partCount := int(binary.LittleEndian.Uint16(src[pos : pos+2]))
	pos += 2
	snap.Partitions = make([]PartitionInfo, 0, partCount)
	for i := 0; i < partCount; i++ {
		if pos+14 > len(src) {
			return nil, errors.New("zro: truncated partition entry")
		}
		snap.Partitions = append(snap.Partitions, PartitionInfo{
			PartitionID: binary.LittleEndian.Uint16(src[pos : pos+2]),
			LeaderID:    binary.LittleEndian.Uint32(src[pos+2 : pos+6]),
			Term:        binary.LittleEndian.Uint64(src[pos+6 : pos+14]),
		})
		pos += 14
	}
	return snap, nil
}
