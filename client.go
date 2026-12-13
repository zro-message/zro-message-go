package zro

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

const (
	defaultConnectTimeout         = 5 * time.Second
	defaultWriteTimeout           = 5 * time.Second
	defaultControlTimeout         = 5 * time.Second
	defaultKeepAlive              = 30 * time.Second
	defaultMaxBufferedMsgs        = 65536
	defaultMaxSubjectCache        = 65536
	defaultMaxReassemblyTransfers = 64
	defaultMaxReassemblyBytes     = 32 * 1024 * 1024
	defaultReassemblyTTL          = 30 * time.Second
)

// BrokerError represents an explicit OpError status code returned by zrod
// (e.g. 401 Unauthorized, 403 RBAC Denied, 429 Tenant Quota Exceeded).
type BrokerError struct {
	Code uint32
}

func (e *BrokerError) Error() string {
	return fmt.Sprintf("zro: broker error code %d", e.Code)
}

// NotLeaderError is returned when a Tier 2 Quorum write/cancel/update hits a Follower node.
type NotLeaderError struct {
	LeaderID   uint32
	LeaderAddr string
}

func (e *NotLeaderError) Error() string {
	return fmt.Sprintf("zro: not leader (leader_id=%d, leader_addr=%s)", e.LeaderID, e.LeaderAddr)
}

// ClientOptions configures timeouts, keepalive, TLS, auth, bounds, and auto-reconnect for Client.
type ClientOptions struct {
	ConnectTimeout         time.Duration
	WriteTimeout           time.Duration
	ControlTimeout         time.Duration
	KeepAlive              time.Duration
	AutoReconnect          bool
	AuthToken              string
	TLSConfig              *tls.Config
	MaxBufferedMsgs        int
	MaxSubjectCache        int
	MaxReassemblyTransfers int
	MaxReassemblyBytes     int
	ReassemblyTTL          time.Duration
}

func (o ClientOptions) withDefaults() ClientOptions {
	if o.ConnectTimeout <= 0 {
		o.ConnectTimeout = defaultConnectTimeout
	}
	if o.WriteTimeout <= 0 {
		o.WriteTimeout = defaultWriteTimeout
	}
	if o.ControlTimeout <= 0 {
		o.ControlTimeout = defaultControlTimeout
	}
	if o.KeepAlive <= 0 {
		o.KeepAlive = defaultKeepAlive
	}
	if o.MaxBufferedMsgs <= 0 {
		o.MaxBufferedMsgs = defaultMaxBufferedMsgs
	}
	if o.MaxSubjectCache <= 0 {
		o.MaxSubjectCache = defaultMaxSubjectCache
	}
	if o.MaxReassemblyTransfers <= 0 {
		o.MaxReassemblyTransfers = defaultMaxReassemblyTransfers
	}
	if o.MaxReassemblyBytes <= 0 {
		o.MaxReassemblyBytes = defaultMaxReassemblyBytes
	}
	if o.ReassemblyTTL <= 0 {
		o.ReassemblyTTL = defaultReassemblyTTL
	}
	return o
}

// PublishOptions configures per-message delivery semantics.
type PublishOptions struct {
	Category    DeliveryCategory
	DeliverAtMs uint64
	Delay       time.Duration
	Tier        DeliveryTier
	Priority    uint8
	CRC         bool
	// Optional caller-supplied UUIDv7 (if zero/NilUUID, SDK generates NewUUIDv7()).
	MsgUUID UUIDv7
	// Optional originating cluster/region ID carried in ExtHeader::OriginClusterId
	// for async geo-replication anti-loop detection (0 = unset).
	OriginClusterID uint32
}

// BroadcastOpts returns PublishOptions for fan-out broadcast delivery.
func BroadcastOpts() PublishOptions { return PublishOptions{Category: CategoryBroadcast} }

// OneToOneOpts returns PublishOptions for 1-to-1 competing-consumer unicast delivery.
func OneToOneOpts() PublishOptions { return PublishOptions{Category: CategoryOneToOne} }

// MaxConsumersOpts returns PublishOptions capping delivery to at most n unique consumers.
func MaxConsumersOpts(n uint32) PublishOptions {
	return PublishOptions{Category: MaxConsumers(n)}
}

// UpdateOptions specifies which fields of a pending/scheduled message to mutate by UUIDv7.
type UpdateOptions struct {
	DeliverAtMs       *uint64
	Delay             *time.Duration
	Immediate         bool
	Payload           []byte
	SetPayload        bool
	Category          *DeliveryCategory
	Priority          *uint8
	IfUndeliveredOnly bool
	CRC               bool
}

// Message is a decoded ZROv1 delivery received by a subscriber.
type Message struct {
	MsgUUID     UUIDv7
	SubjectID   uint32
	SubID       uint32
	Category    DeliveryCategory
	DeliverAtMs     uint64
	OriginClusterID uint32
	Payload         []byte
}

type subCreditTracker struct {
	window        uint32
	consumedMsgs  uint32
	consumedBytes uint64
}

type subSpec struct {
	pattern string
	window  uint32
}

type reassemblyKey struct {
	subjectID  uint32
	subID      uint32
	transferID uint64
}

type reassemblyEntry struct {
	msgUUID     UUIDv7
	category    DeliveryCategory
	deliverAtMs uint64
	totalChunks uint16
	totalLen    uint32
	received    uint16
	storedBytes int
	chunks      [][]byte
	createdAt   time.Time
}

type chunkReassembler struct {
	entries      map[reassemblyKey]*reassemblyEntry
	totalBytes   int
	maxTransfers int
	maxBytes     int
	ttl          time.Duration
}

func newChunkReassembler(maxTransfers, maxBytes int, ttl time.Duration) *chunkReassembler {
	return &chunkReassembler{
		entries:      make(map[reassemblyKey]*reassemblyEntry),
		maxTransfers: maxTransfers,
		maxBytes:     maxBytes,
		ttl:          ttl,
	}
}

func (r *chunkReassembler) reset() {
	clear(r.entries)
	r.totalBytes = 0
}

func (r *chunkReassembler) evictExpired(now time.Time) {
	for k, e := range r.entries {
		if now.Sub(e.createdAt) >= r.ttl {
			r.totalBytes -= e.storedBytes
			delete(r.entries, k)
		}
	}
	if r.totalBytes < 0 {
		r.totalBytes = 0
	}
}

func (r *chunkReassembler) push(hdr FrameHeader, meta ChunkMeta, chunkPayload []byte) (*Message, bool, error) {
	if meta.TotalChunks == 0 || meta.TotalChunks > MaxChunks || meta.ChunkIdx >= meta.TotalChunks {
		return nil, false, ErrMalformedExtHeaders
	}
	if int(meta.TotalLen) > MaxChunkedPayloadLen {
		return nil, false, ErrPayloadTooLarge
	}

	now := time.Now()
	key := reassemblyKey{
		subjectID:  hdr.SubjectID,
		subID:      hdr.Aux,
		transferID: meta.TransferID,
	}

	entry, exists := r.entries[key]
	if !exists {
		if len(r.entries) >= r.maxTransfers {
			r.evictExpired(now)
		}
		if len(r.entries) >= r.maxTransfers {
			return nil, false, ErrReassemblyBufferFull
		}
		entry = &reassemblyEntry{
			msgUUID:     hdr.MsgUUID,
			category:    DeliveryCategory(hdr.MaxConsumers),
			deliverAtMs: hdr.DeliverAtMs,
			totalChunks: meta.TotalChunks,
			totalLen:    meta.TotalLen,
			chunks:      make([][]byte, meta.TotalChunks),
			createdAt:   now,
		}
		r.entries[key] = entry
	} else {
		if entry.totalChunks != meta.TotalChunks || entry.totalLen != meta.TotalLen {
			return nil, false, ErrMalformedExtHeaders
		}
	}

	if entry.chunks[meta.ChunkIdx] == nil {
		if r.totalBytes+len(chunkPayload) > r.maxBytes {
			r.evictExpired(now)
		}
		if r.totalBytes+len(chunkPayload) > r.maxBytes {
			// Remove newly created empty entry if we couldn't fit its first chunk.
			if entry.received == 0 {
				delete(r.entries, key)
			}
			return nil, false, ErrReassemblyBufferFull
		}
		if meta.ChunkIdx == 0 {
			entry.msgUUID = hdr.MsgUUID
		}
		entry.chunks[meta.ChunkIdx] = chunkPayload
		entry.received++
		entry.storedBytes += len(chunkPayload)
		r.totalBytes += len(chunkPayload)
	}

	if entry.received < entry.totalChunks {
		return nil, false, nil
	}

	delete(r.entries, key)
	r.totalBytes -= entry.storedBytes
	if r.totalBytes < 0 {
		r.totalBytes = 0
	}

	if uint32(entry.storedBytes) != entry.totalLen {
		return nil, false, ErrMalformedExtHeaders
	}
	full := make([]byte, 0, entry.totalLen)
	for _, ch := range entry.chunks {
		full = append(full, ch...)
	}
	return &Message{
		MsgUUID:     entry.msgUUID,
		SubjectID:   hdr.SubjectID,
		SubID:       hdr.Aux,
		Category:    entry.category,
		DeliverAtMs: entry.deliverAtMs,
		Payload:     full,
	}, true, nil
}

// Client is a low-latency native TCP / TLS 1.3 client for zromessage.
// Not safe for concurrent use by multiple goroutines; use one Client per goroutine or a pool.
type Client struct {
	addr              string
	useTLS            bool
	tlsConfig         *tls.Config
	authToken         string
	opts              ClientOptions
	conn              net.Conn
	txBuf             []byte
	rxBuf             []byte
	rxPos             int
	readChunk         [65536]byte
	subjectCache      map[string]uint32
	nextSubID         uint32
	subCredits        map[uint32]*subCreditTracker
	activeSubs        map[uint32]subSpec
	autoCredit        bool
	bufferedMsgs      []*Message
	reassembler       *chunkReassembler
	lastDeadline      time.Time
	lastWriteDeadline time.Time
	broken            bool
}

// Connect establishes a plain TCP (TCP_NODELAY + keepalive) connection to zrod.
func Connect(addr string) (*Client, error) {
	return ConnectWithOptions(addr, ClientOptions{})
}

// ConnectTLS establishes a TLS 1.3 encrypted connection to zrod's --tls-listen gateway.
// Passing a nil tlsConfig safely uses default TLS 1.3 settings.
func ConnectTLS(addr string, tlsConfig *tls.Config) (*Client, error) {
	var cfg *tls.Config
	if tlsConfig != nil {
		cfg = tlsConfig.Clone()
	} else {
		cfg = &tls.Config{}
	}
	if cfg.MinVersion == 0 {
		cfg.MinVersion = tls.VersionTLS13
	}
	opts := ClientOptions{TLSConfig: cfg}
	return ConnectWithOptions(addr, opts)
}

// ConnectWithOptions establishes a TCP or TLS connection with custom timeouts, keepalive, auth, and reconnect options.
func ConnectWithOptions(addr string, opts ClientOptions) (*Client, error) {
	opts = opts.withDefaults()
	useTLS := opts.TLSConfig != nil
	var tlsCfg *tls.Config
	if useTLS {
		tlsCfg = opts.TLSConfig.Clone()
		if tlsCfg.MinVersion == 0 {
			tlsCfg.MinVersion = tls.VersionTLS13
		}
	}

	conn, err := dialConn(addr, useTLS, tlsCfg, opts)
	if err != nil {
		return nil, err
	}

	c := newClient(conn, addr, useTLS, tlsCfg, opts)
	if opts.AuthToken != "" {
		if _, err := c.Authenticate(opts.AuthToken); err != nil {
			_ = c.Close()
			return nil, err
		}
	}
	return c, nil
}

func dialConn(addr string, useTLS bool, tlsCfg *tls.Config, opts ClientOptions) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:   opts.ConnectTimeout,
		KeepAlive: opts.KeepAlive,
	}
	if useTLS {
		conn, err := tls.DialWithDialer(dialer, "tcp", addr, tlsCfg)
		if err != nil {
			return nil, err
		}
		if raw, ok := conn.NetConn().(*net.TCPConn); ok {
			_ = raw.SetNoDelay(true)
			_ = raw.SetKeepAlive(true)
			_ = raw.SetKeepAlivePeriod(opts.KeepAlive)
		}
		return conn, nil
	}
	conn, err := dialer.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
		_ = tcp.SetKeepAlive(true)
		_ = tcp.SetKeepAlivePeriod(opts.KeepAlive)
	}
	return conn, nil
}

func newClient(conn net.Conn, addr string, useTLS bool, tlsCfg *tls.Config, opts ClientOptions) *Client {
	opts = opts.withDefaults()
	return &Client{
		addr:         addr,
		useTLS:       useTLS,
		tlsConfig:    tlsCfg,
		authToken:    opts.AuthToken,
		opts:         opts,
		conn:         conn,
		txBuf:        make([]byte, HeaderLen+MaxFrameBodyLen),
		rxBuf:        make([]byte, 0, 131072),
		subjectCache: make(map[string]uint32, 32),
		nextSubID:    1,
		subCredits:   make(map[uint32]*subCreditTracker, 8),
		activeSubs:   make(map[uint32]subSpec, 8),
		autoCredit:   true,
		reassembler:  newChunkReassembler(opts.MaxReassemblyTransfers, opts.MaxReassemblyBytes, opts.ReassemblyTTL),
	}
}

// Close closes the underlying TCP/TLS connection.
func (c *Client) Close() error {
	if c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

// IsBroken returns true if the connection suffered a protocol/timeout desync and must be reconnected.
func (c *Client) IsBroken() bool {
	return c.broken
}

func (c *Client) markBroken() {
	c.broken = true
	c.rxBuf = c.rxBuf[:0]
	c.rxPos = 0
}

func (c *Client) ensureUsable() error {
	if !c.broken {
		return nil
	}
	if c.opts.AutoReconnect && c.addr != "" {
		return c.Reconnect()
	}
	return ErrConnectionBroken
}

// Reconnect dials a fresh TCP/TLS connection, clears cached subject IDs and buffers,
// re-authenticates if a token was configured, and re-subscribes all active subscriptions.
func (c *Client) Reconnect() error {
	if c.addr == "" {
		return ErrConnectionBroken
	}
	if c.conn != nil {
		_ = c.conn.Close()
	}
	conn, err := dialConn(c.addr, c.useTLS, c.tlsConfig, c.opts)
	if err != nil {
		c.broken = true
		return err
	}
	c.conn = conn
	c.broken = false
	c.rxBuf = c.rxBuf[:0]
	c.rxPos = 0
	c.lastDeadline = time.Time{}
	c.lastWriteDeadline = time.Time{}
	clear(c.subjectCache)
	for i := range c.bufferedMsgs {
		c.bufferedMsgs[i] = nil
	}
	c.bufferedMsgs = c.bufferedMsgs[:0]
	c.reassembler.reset()

	if c.authToken != "" {
		if _, err := c.Authenticate(c.authToken); err != nil {
			c.markBroken()
			return err
		}
	}

	// Resubscribe active subscriptions preserving original subIDs and credit windows.
	for subID, spec := range c.activeSubs {
		hdr := FrameHeader{
			Opcode:       OpSub,
			MaxConsumers: spec.window,
			Aux:          subID,
		}
		if err := c.sendFrame(hdr, []byte(spec.pattern)); err != nil {
			c.markBroken()
			return err
		}
		ack, _, err := c.readControlFrame(OpSub)
		if err != nil {
			return err
		}
		if ack.Aux != subID {
			c.markBroken()
			return fmt.Errorf("zro: unexpected resub ack %d != %d", ack.Aux, subID)
		}
		c.subCredits[subID] = &subCreditTracker{window: spec.window}
	}
	return nil
}

// SetAutoCredit toggles automatic batched credit replenishment on NextMessage.
func (c *Client) SetAutoCredit(enabled bool) {
	c.autoCredit = enabled
}

// Heartbeat performs a Ping health check, transparently reconnecting first if AutoReconnect is enabled.
func (c *Client) Heartbeat() (time.Duration, error) {
	rtt, err := c.Ping()
	if err != nil && c.opts.AutoReconnect && c.addr != "" {
		if rerr := c.Reconnect(); rerr != nil {
			return 0, rerr
		}
		return c.Ping()
	}
	return rtt, err
}

// Ping measures wire round-trip latency to zrod.
func (c *Client) Ping() (time.Duration, error) {
	if err := c.ensureUsable(); err != nil {
		return 0, err
	}
	t0 := time.Now()
	hdr := FrameHeader{Opcode: OpPing, Aux: 0x1234}
	if err := c.sendFrame(hdr, nil); err != nil {
		return 0, err
	}
	ack, _, err := c.readControlFrame(OpPong)
	if err != nil {
		return 0, err
	}
	if ack.Aux != 0x1234 {
		c.markBroken()
		return 0, fmt.Errorf("zro: unexpected pong aux %d", ack.Aux)
	}
	return time.Since(t0), nil
}

// Authenticate sends a bearer token (OpAuth) and returns the assigned tenantID on success.
func (c *Client) Authenticate(token string) (uint32, error) {
	if err := c.ensureUsable(); err != nil {
		return 0, err
	}
	hdr := FrameHeader{Opcode: OpAuth}
	if err := c.sendFrame(hdr, []byte(token)); err != nil {
		return 0, err
	}
	ack, _, err := c.readControlFrame(OpAuthAck)
	if err != nil {
		return 0, err
	}
	if ack.Aux != 0 {
		return 0, &BrokerError{Code: ack.Aux}
	}
	c.authToken = token
	return ack.SubjectID, nil
}

// ClusterTopology fetches the live Multi-Raft node & partition placement map.
func (c *Client) ClusterTopology() (*TopologySnapshot, error) {
	if err := c.ensureUsable(); err != nil {
		return nil, err
	}
	hdr := FrameHeader{Opcode: OpClusterTopology}
	if err := c.sendFrame(hdr, nil); err != nil {
		return nil, err
	}
	_, body, err := c.readControlFrame(OpClusterTopologyAck)
	if err != nil {
		return nil, err
	}
	return decodeTopology(body)
}

// RegisterSubject interns a UTF-8 subject string to a cached numeric subjectID.
func (c *Client) RegisterSubject(subject string) (uint32, error) {
	if err := c.ensureUsable(); err != nil {
		return 0, err
	}
	if id, ok := c.subjectCache[subject]; ok {
		return id, nil
	}
	hdr := FrameHeader{Opcode: OpRegSubject}
	if err := c.sendFrame(hdr, []byte(subject)); err != nil {
		return 0, err
	}
	ack, _, err := c.readControlFrame(OpRegSubjectAck)
	if err != nil {
		return 0, err
	}
	if len(c.subjectCache) >= c.opts.MaxSubjectCache {
		clear(c.subjectCache)
	}
	c.subjectCache[subject] = ack.SubjectID
	return ack.SubjectID, nil
}

// delayToDeliverAtMs converts a positive delay to a Unix ms timestamp, rejecting negative delays
// and rounding sub-millisecond positive delays up to 1ms so they never truncate to 0 (immediate).
func delayToDeliverAtMs(delay time.Duration) (uint64, error) {
	if delay < 0 {
		return 0, ErrInvalidDelay
	}
	if delay == 0 {
		return 0, nil
	}
	ms := delay.Milliseconds()
	if ms == 0 {
		ms = 1
	}
	nowMs := clampUUIDv7Timestamp(time.Now().UnixMilli())
	return nowMs + uint64(ms), nil
}

// Publish sends a message with client-generated (or caller-supplied) mandatory UUIDv7.
// Payloads > 64 KiB (up to 16 MiB) are automatically chunked via CHUNKED + ChunkMeta.
func (c *Client) Publish(subject string, payload []byte, opts PublishOptions) (UUIDv7, error) {
	if opts.Delay < 0 {
		return NilUUID, ErrInvalidDelay
	}
	if len(payload) > MaxChunkedPayloadLen {
		return NilUUID, ErrPayloadTooLarge
	}
	sid, err := c.RegisterSubject(subject)
	if err != nil {
		return NilUUID, err
	}
	return c.PublishByID(sid, payload, opts)
}

// PublishByID is the zero-lookup hot-path publish using a pre-registered subjectID.
// Payloads > 64 KiB (up to 16 MiB) are automatically chunked via CHUNKED + ChunkMeta.
func (c *Client) PublishByID(subjectID uint32, payload []byte, opts PublishOptions) (UUIDv7, error) {
	if err := c.ensureUsable(); err != nil {
		return NilUUID, err
	}
	if opts.Delay < 0 {
		return NilUUID, ErrInvalidDelay
	}
	if len(payload) > MaxChunkedPayloadLen {
		return NilUUID, ErrPayloadTooLarge
	}
	id := opts.MsgUUID
	if id == NilUUID {
		id = NewUUIDv7()
	}
	deliverAt := opts.DeliverAtMs
	if opts.Delay > 0 && deliverAt == 0 {
		var err error
		deliverAt, err = delayToDeliverAtMs(opts.Delay)
		if err != nil {
			return NilUUID, err
		}
	}
	extOverhead := 0
	if opts.OriginClusterID != 0 {
		extOverhead = originClusterExtLen
	}
	if len(payload)+extOverhead <= MaxFrameBodyLen {
		hdr := FrameHeader{
			Opcode:       OpPub,
			Flags:        MakeFlags(opts.Tier, opts.Priority, opts.CRC),
			SubjectID:    subjectID,
			MsgUUID:      id,
			DeliverAtMs:  deliverAt,
			MaxConsumers: uint32(opts.Category),
		}
		if opts.OriginClusterID != 0 {
			var extBuf [originClusterExtLen]byte
			encodeOriginClusterExt(opts.OriginClusterID, extBuf[:])
			if err := c.sendFrameWithExt(hdr, extBuf[:], payload); err != nil {
				return NilUUID, err
			}
		} else {
			if err := c.sendFrame(hdr, payload); err != nil {
				return NilUUID, err
			}
		}
		return id, nil
	}

	_, err := c.sendChunked(subjectID, id, payload, deliverAt, opts, false)
	if err != nil {
		return NilUUID, err
	}
	return id, nil
}

func (c *Client) sendChunked(subjectID uint32, logicalID UUIDv7, payload []byte, deliverAt uint64, opts PublishOptions, awaitAck bool) (uint32, error) {
	totalLen := len(payload)
	totalChunks := (totalLen + MaxChunkPayloadLen - 1) / MaxChunkPayloadLen
	if totalChunks > MaxChunks {
		return 0, ErrPayloadTooLarge
	}
	transferID := binary.LittleEndian.Uint64(logicalID[8:16])
	if transferID == 0 {
		transferID = 1
	}

	var extBuf [ChunkMetaOverheadLen]byte
	var lastIdx uint32
	baseFlags := MakeFlags(opts.Tier, opts.Priority, opts.CRC) | flagChunked

	for idx := 0; idx < totalChunks; idx++ {
		start := idx * MaxChunkPayloadLen
		end := start + MaxChunkPayloadLen
		if end > totalLen {
			end = totalLen
		}
		chunkUUID := logicalID
		if idx > 0 {
			chunkUUID = NewUUIDv7()
		}
		meta := ChunkMeta{
			TransferID:  transferID,
			ChunkIdx:    uint16(idx),
			TotalChunks: uint16(totalChunks),
			TotalLen:    uint32(totalLen),
		}
		encodeChunkMetaExt(meta, extBuf[:])
		hdr := FrameHeader{
			Opcode:       OpPub,
			Flags:        baseFlags,
			SubjectID:    subjectID,
			MsgUUID:      chunkUUID,
			DeliverAtMs:  deliverAt,
			MaxConsumers: uint32(opts.Category),
		}
		if err := c.sendFrameWithExt(hdr, extBuf[:], payload[start:end]); err != nil {
			return 0, err
		}
		if awaitAck {
			ack, _, err := c.readControlFrame(OpPubAck)
			if err != nil {
				return 0, err
			}
			if ack.MsgUUID != chunkUUID {
				c.markBroken()
				return 0, fmt.Errorf("zro: chunked pub_ack uuid mismatch")
			}
			lastIdx = ack.Aux
		}
	}
	return lastIdx, nil
}

// PublishBatch packs multiple messages into one or more OpPubBatch frames (up to 64 KiB each).
// Returns the slice of generated/supplied UUIDv7s in the same order as msgs.
func (c *Client) PublishBatch(subject string, msgs []BatchMessage, tier DeliveryTier, priority uint8, crc bool) ([]UUIDv7, error) {
	if len(msgs) == 0 {
		return nil, nil
	}
	for _, m := range msgs {
		if m.Delay < 0 {
			return nil, ErrInvalidDelay
		}
		if BatchEntryHeaderLen+len(m.Payload) > MaxFrameBodyLen {
			return nil, ErrBodyTooLarge
		}
	}
	sid, err := c.RegisterSubject(subject)
	if err != nil {
		return nil, err
	}
	return c.PublishBatchByID(sid, msgs, tier, priority, crc)
}

// PublishBatchByID packs multiple messages into one or more OpPubBatch frames for a pre-registered subjectID.
func (c *Client) PublishBatchByID(subjectID uint32, msgs []BatchMessage, tier DeliveryTier, priority uint8, crc bool) ([]UUIDv7, error) {
	if err := c.ensureUsable(); err != nil {
		return nil, err
	}
	if len(msgs) == 0 {
		return nil, nil
	}
	uuids := make([]UUIDv7, len(msgs))
	deliverAts := make([]uint64, len(msgs))
	for i, m := range msgs {
		if m.Delay < 0 {
			return nil, ErrInvalidDelay
		}
		if BatchEntryHeaderLen+len(m.Payload) > MaxFrameBodyLen {
			return nil, ErrBodyTooLarge
		}
		id := m.MsgUUID
		if id == NilUUID {
			id = NewUUIDv7()
		}
		if !id.IsValidV7() {
			return nil, ErrInvalidUUIDv7
		}
		uuids[i] = id
		da := m.DeliverAtMs
		if m.Delay > 0 && da == 0 {
			var err error
			da, err = delayToDeliverAtMs(m.Delay)
			if err != nil {
				return nil, err
			}
		}
		deliverAts[i] = da
	}

	flags := MakeFlags(tier, priority, crc)
	i := 0
	for i < len(msgs) {
		pos := HeaderLen
		var count uint32
		for i < len(msgs) {
			entryLen := BatchEntryHeaderLen + len(msgs[i].Payload)
			if (pos-HeaderLen)+entryLen > MaxFrameBodyLen {
				break
			}
			binary.LittleEndian.PutUint32(c.txBuf[pos:pos+4], uint32(len(msgs[i].Payload)))
			copy(c.txBuf[pos+4:pos+20], uuids[i][:])
			binary.LittleEndian.PutUint64(c.txBuf[pos+20:pos+28], deliverAts[i])
			binary.LittleEndian.PutUint32(c.txBuf[pos+28:pos+32], uint32(msgs[i].Category))
			copy(c.txBuf[pos+32:pos+entryLen], msgs[i].Payload)
			pos += entryLen
			count++
			i++
		}
		batchUUID := NewUUIDv7()
		bodyLen := pos - HeaderLen
		hdr := FrameHeader{
			Opcode:    OpPubBatch,
			Flags:     flags,
			SubjectID: subjectID,
			MsgUUID:   batchUUID,
			Aux:       count,
		}
		// Write header directly at c.txBuf[0:HeaderLen] (body is already in place at c.txBuf[HeaderLen:pos]).
		c.txBuf[0] = magicBytes[0]
		c.txBuf[1] = magicBytes[1]
		c.txBuf[2] = byte(hdr.Opcode) & 0x3F
		c.txBuf[3] = byte(hdr.Flags &^ flagHasExt)
		binary.LittleEndian.PutUint32(c.txBuf[4:8], hdr.SubjectID)
		copy(c.txBuf[8:24], hdr.MsgUUID[:])
		binary.LittleEndian.PutUint64(c.txBuf[24:32], 0)
		binary.LittleEndian.PutUint32(c.txBuf[32:36], 0)
		binary.LittleEndian.PutUint32(c.txBuf[36:40], uint32(bodyLen))
		binary.LittleEndian.PutUint32(c.txBuf[40:44], hdr.Aux)
		binary.LittleEndian.PutUint32(c.txBuf[44:48], 0)
		if hdr.Flags.CRCEnabled() {
			crcVal := crc32UpdateFrame(c.txBuf[:pos])
			binary.LittleEndian.PutUint32(c.txBuf[44:48], crcVal)
		}
		if err := c.writeAll(c.txBuf[:pos]); err != nil {
			return nil, err
		}
	}
	return uuids, nil
}

func crc32UpdateFrame(frame []byte) uint32 {
	c := crc32Checksum(frame[0:44])
	if len(frame) > HeaderLen {
		c = crc32Update(c, frame[HeaderLen:])
	}
	return c
}

func crc32Checksum(b []byte) uint32 {
	var c uint32
	return crc32Update(c, b)
}

func crc32Update(c uint32, b []byte) uint32 {
	// Delegate to standard library Castagnoli table from proto.go.
	return updateCRC32C(c, b)
}

// PublishDurable publishes a Tier 1 Local WAL message and awaits broker OpPubAck confirmation.
func (c *Client) PublishDurable(subject string, payload []byte, opts PublishOptions) (UUIDv7, uint32, error) {
	if opts.Delay < 0 {
		return NilUUID, 0, ErrInvalidDelay
	}
	if len(payload) > MaxChunkedPayloadLen {
		return NilUUID, 0, ErrPayloadTooLarge
	}
	sid, err := c.RegisterSubject(subject)
	if err != nil {
		return NilUUID, 0, err
	}
	return c.PublishDurableByID(sid, payload, opts)
}

// PublishDurableByID is the zero-lookup Tier 1 durable publish awaiting OpPubAck.
func (c *Client) PublishDurableByID(subjectID uint32, payload []byte, opts PublishOptions) (UUIDv7, uint32, error) {
	opts.Tier = TierLocalWAL
	return c.publishAckedByID(subjectID, payload, opts)
}

// PublishQuorum publishes a Tier 2 Multi-Raft Quorum (RF=3) message and awaits majority OpPubAck.
func (c *Client) PublishQuorum(subject string, payload []byte, opts PublishOptions) (UUIDv7, uint32, error) {
	if opts.Delay < 0 {
		return NilUUID, 0, ErrInvalidDelay
	}
	if len(payload) > MaxChunkedPayloadLen {
		return NilUUID, 0, ErrPayloadTooLarge
	}
	sid, err := c.RegisterSubject(subject)
	if err != nil {
		return NilUUID, 0, err
	}
	return c.PublishQuorumByID(sid, payload, opts)
}

// PublishQuorumByID is the zero-lookup Tier 2 Quorum publish awaiting majority OpPubAck.
func (c *Client) PublishQuorumByID(subjectID uint32, payload []byte, opts PublishOptions) (UUIDv7, uint32, error) {
	opts.Tier = TierQuorum
	return c.publishAckedByID(subjectID, payload, opts)
}

func (c *Client) publishAckedByID(subjectID uint32, payload []byte, opts PublishOptions) (UUIDv7, uint32, error) {
	if err := c.ensureUsable(); err != nil {
		return NilUUID, 0, err
	}
	if opts.Delay < 0 {
		return NilUUID, 0, ErrInvalidDelay
	}
	if len(payload) > MaxChunkedPayloadLen {
		return NilUUID, 0, ErrPayloadTooLarge
	}
	if len(payload) > MaxFrameBodyLen {
		id := opts.MsgUUID
		if id == NilUUID {
			id = NewUUIDv7()
		}
		deliverAt := opts.DeliverAtMs
		if opts.Delay > 0 && deliverAt == 0 {
			var err error
			deliverAt, err = delayToDeliverAtMs(opts.Delay)
			if err != nil {
				return NilUUID, 0, err
			}
		}
		idx, err := c.sendChunked(subjectID, id, payload, deliverAt, opts, true)
		if err != nil {
			return NilUUID, 0, err
		}
		return id, idx, nil
	}

	id, err := c.PublishByID(subjectID, payload, opts)
	if err != nil {
		return NilUUID, 0, err
	}
	ack, _, err := c.readControlFrame(OpPubAck)
	if err != nil {
		return NilUUID, 0, err
	}
	if ack.MsgUUID != id {
		c.markBroken()
		return NilUUID, 0, fmt.Errorf("zro: pub_ack uuid mismatch")
	}
	return id, ack.Aux, nil
}

// Cancel cancels a scheduled or pending message by its mandatory UUIDv7.
func (c *Client) Cancel(subject string, id UUIDv7) (CancelAckInfo, error) {
	if !id.IsValidV7() {
		return CancelAckInfo{}, ErrInvalidUUIDv7
	}
	sid, err := c.RegisterSubject(subject)
	if err != nil {
		return CancelAckInfo{}, err
	}
	hdr := FrameHeader{
		Opcode:    OpCancel,
		SubjectID: sid,
		MsgUUID:   id,
	}
	if err := c.sendFrame(hdr, nil); err != nil {
		return CancelAckInfo{}, err
	}
	ack, _, err := c.readControlFrame(OpCancelAck)
	if err != nil {
		return CancelAckInfo{}, err
	}
	if ack.MsgUUID != id {
		c.markBroken()
		return CancelAckInfo{}, fmt.Errorf("zro: cancel_ack uuid mismatch")
	}
	return unpackCancelAck(ack.Aux), nil
}

// Update mutates an undelivered/scheduled message (deliver time, payload, category, priority) by UUIDv7.
func (c *Client) Update(subject string, id UUIDv7, opts UpdateOptions) (UpdateAckInfo, error) {
	if !id.IsValidV7() {
		return UpdateAckInfo{}, ErrInvalidUUIDv7
	}
	var mask UpdateMask
	var deliverAt uint64
	if opts.Immediate {
		mask |= UpdateDeliverAt
		deliverAt = 0
	} else if opts.DeliverAtMs != nil {
		mask |= UpdateDeliverAt
		deliverAt = *opts.DeliverAtMs
	} else if opts.Delay != nil {
		if *opts.Delay < 0 {
			return UpdateAckInfo{}, ErrInvalidDelay
		}
		mask |= UpdateDeliverAt
		var err error
		deliverAt, err = delayToDeliverAtMs(*opts.Delay)
		if err != nil {
			return UpdateAckInfo{}, err
		}
	}

	var payload []byte
	if opts.SetPayload || opts.Payload != nil {
		if len(opts.Payload) > MaxFrameBodyLen {
			return UpdateAckInfo{}, ErrBodyTooLarge
		}
		mask |= UpdatePayload
		payload = opts.Payload
	}
	var maxConsumers uint32
	if opts.Category != nil {
		mask |= UpdateCategory
		maxConsumers = uint32(*opts.Category)
	}
	var prio uint8
	if opts.Priority != nil {
		mask |= UpdatePriority
		prio = *opts.Priority
	}
	if opts.IfUndeliveredOnly {
		mask |= UpdateIfUndeliveredOnly
	}
	// Validate UpdateMask BEFORE RegisterSubject so invalid requests never hit the network.
	if (mask & updateMutationBits) == 0 {
		return UpdateAckInfo{}, ErrInvalidUpdate
	}

	sid, err := c.RegisterSubject(subject)
	if err != nil {
		return UpdateAckInfo{}, err
	}

	hdr := FrameHeader{
		Opcode:       OpUpdate,
		Flags:        MakeFlags(TierPolicyDefault, prio, opts.CRC),
		SubjectID:    sid,
		MsgUUID:      id,
		DeliverAtMs:  deliverAt,
		MaxConsumers: maxConsumers,
		Aux:          uint32(mask),
	}
	if err := c.sendFrame(hdr, payload); err != nil {
		return UpdateAckInfo{}, err
	}
	ack, _, err := c.readControlFrame(OpUpdateAck)
	if err != nil {
		return UpdateAckInfo{}, err
	}
	if ack.MsgUUID != id {
		c.markBroken()
		return UpdateAckInfo{}, fmt.Errorf("zro: update_ack uuid mismatch")
	}
	return unpackUpdateAck(ack.Aux), nil
}

func (c *Client) allocateSubID() uint32 {
	for {
		id := c.nextSubID
		c.nextSubID++
		if c.nextSubID == 0 {
			c.nextSubID = 1
		}
		if id == 0 {
			continue
		}
		if _, exists := c.activeSubs[id]; !exists {
			return id
		}
	}
}

// Subscribe subscribes to a subject or wildcard pattern (`orders.*`, `orders.>`) with a credit window.
func (c *Client) Subscribe(pattern string, creditWindow uint32) (uint32, error) {
	if err := c.ensureUsable(); err != nil {
		return 0, err
	}
	subID := c.allocateSubID()
	if creditWindow == 0 {
		creditWindow = 65536
	}
	hdr := FrameHeader{
		Opcode:       OpSub,
		MaxConsumers: creditWindow,
		Aux:          subID,
	}
	if err := c.sendFrame(hdr, []byte(pattern)); err != nil {
		return 0, err
	}
	ack, _, err := c.readControlFrame(OpSub)
	if err != nil {
		return 0, err
	}
	if ack.Aux != subID {
		c.markBroken()
		return 0, fmt.Errorf("zro: unexpected sub ack %d != %d", ack.Aux, subID)
	}
	c.subCredits[subID] = &subCreditTracker{window: creditWindow}
	c.activeSubs[subID] = subSpec{pattern: pattern, window: creditWindow}
	return subID, nil
}

// Unsubscribe removes an active subscription.
func (c *Client) Unsubscribe(subID uint32) error {
	if err := c.ensureUsable(); err != nil {
		return err
	}
	hdr := FrameHeader{Opcode: OpUnsub, Aux: subID}
	delete(c.subCredits, subID)
	delete(c.activeSubs, subID)
	return c.sendFrame(hdr, nil)
}

// SendCredits grants additional message/byte credits for subID (also draining any disk spill).
func (c *Client) SendCredits(subID uint32, msgCredits uint32, byteCredits uint64) error {
	var body [12]byte
	binary.LittleEndian.PutUint32(body[0:4], msgCredits)
	binary.LittleEndian.PutUint64(body[4:12], byteCredits)
	hdr := FrameHeader{Opcode: OpCredit, Aux: subID}
	return c.sendFrame(hdr, body[:])
}

// Ack confirms successful processing of a durable delivered message.
func (c *Client) Ack(msg *Message) error {
	if err := c.ensureUsable(); err != nil {
		return err
	}
	hdr := FrameHeader{
		Opcode:    OpAck,
		SubjectID: msg.SubjectID,
		MsgUUID:   msg.MsgUUID,
		Aux:       msg.SubID,
	}
	return c.sendFrame(hdr, nil)
}

// Nack negatively acknowledges msg; retryDelay == 0 requeues immediately, > 0 schedules via Timing Wheel.
func (c *Client) Nack(msg *Message, retryDelay time.Duration) error {
	if err := c.ensureUsable(); err != nil {
		return err
	}
	deliverAt, err := delayToDeliverAtMs(retryDelay)
	if err != nil {
		return err
	}
	hdr := FrameHeader{
		Opcode:      OpNack,
		SubjectID:   msg.SubjectID,
		MsgUUID:     msg.MsgUUID,
		DeliverAtMs: deliverAt,
		Aux:         msg.SubID,
	}
	return c.sendFrame(hdr, nil)
}

// Term immediately routes msg to its Declarative Dead-Letter Subject (`dlq.<subject>`).
func (c *Client) Term(msg *Message) error {
	if err := c.ensureUsable(); err != nil {
		return err
	}
	hdr := FrameHeader{
		Opcode:    OpTerm,
		SubjectID: msg.SubjectID,
		MsgUUID:   msg.MsgUUID,
		Aux:       msg.SubID,
	}
	return c.sendFrame(hdr, nil)
}

// NextMessage waits up to timeout (0 = block indefinitely) for the next delivered message.
// Returns `(nil, nil)` if timeout elapses with no message.
func (c *Client) NextMessage(timeout time.Duration) (*Message, error) {
	if len(c.bufferedMsgs) > 0 {
		msg := c.bufferedMsgs[0]
		c.bufferedMsgs[0] = nil // avoid retaining Message in backing array (sec#22)
		c.bufferedMsgs = c.bufferedMsgs[1:]
		if len(c.bufferedMsgs) == 0 {
			c.bufferedMsgs = c.bufferedMsgs[:0]
		}
		c.accountCreditNoDrop(msg.SubID, len(msg.Payload))
		return msg, nil
	}

	if err := c.ensureUsable(); err != nil {
		return nil, err
	}

	var deadline time.Time
	if timeout > 0 {
		deadline = time.Now().Add(timeout)
	}

	for {
		hdr, extRaw, payload, ok, err := c.tryDecodeBuffered()
		if err != nil {
			c.markBroken()
			return nil, err
		}
		if ok {
			switch hdr.Opcode {
			case OpDeliver:
				// Account credit per wire Deliver frame so multi-chunk transfers never stall flow control.
				c.accountCreditNoDrop(hdr.Aux, len(payload))
				msg, ready, derr := c.handleDeliveryFrame(hdr, extRaw, payload)
				if derr != nil {
					return nil, derr
				}
				if ready {
					return msg, nil
				}
				// Incomplete chunk: keep reading until total deadline.
				if !deadline.IsZero() && !time.Now().Before(deadline) {
					return nil, nil
				}
				continue
			case OpNotLeader:
				return nil, &NotLeaderError{
					LeaderID:   hdr.Aux,
					LeaderAddr: string(payload),
				}
			case OpError:
				return nil, &BrokerError{Code: hdr.Aux}
			case OpCancelNotify:
				// Async cancellation notification: ignore cleanly without desyncing.
				if !deadline.IsZero() && !time.Now().Before(deadline) {
					return nil, nil
				}
				continue
			default:
				if !deadline.IsZero() && !time.Now().Before(deadline) {
					return nil, nil
				}
				continue
			}
		}

		if !deadline.IsZero() && !time.Now().Before(deadline) {
			return nil, nil
		}
		if err := c.ensureReadDeadlineFor(deadline, timeout); err != nil {
			return nil, err
		}
		n, err := c.conn.Read(c.readChunk[:])
		if n > 0 {
			c.rxBuf = append(c.rxBuf, c.readChunk[:n]...)
			continue
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				c.lastDeadline = time.Time{}
				return nil, nil
			}
			c.markBroken()
			return nil, err
		}
		c.markBroken()
		return nil, io.EOF
	}
}

func (c *Client) handleDeliveryFrame(hdr FrameHeader, extRaw, payload []byte) (*Message, bool, error) {
	var originClusterID uint32
	if len(extRaw) > 0 {
		cid, found, err := parseOriginClusterFromExt(extRaw)
		if err != nil {
			return nil, false, err
		}
		if found {
			originClusterID = cid
		}
	}
	if !hdr.Flags.Chunked() {
		return &Message{
			MsgUUID:         hdr.MsgUUID,
			SubjectID:       hdr.SubjectID,
			SubID:           hdr.Aux,
			Category:        DeliveryCategory(hdr.MaxConsumers),
			DeliverAtMs:     hdr.DeliverAtMs,
			OriginClusterID: originClusterID,
			Payload:         payload,
		}, true, nil
	}
	meta, found, err := parseChunkMetaFromExt(extRaw)
	if err != nil || !found {
		return nil, false, ErrMalformedExtHeaders
	}
	msg, ready, err := c.reassembler.push(hdr, meta, payload)
	if ready && msg != nil {
		msg.OriginClusterID = originClusterID
	}
	return msg, ready, err
}

// ensureReadDeadlineFor enforces total deadline semantics without firing early,
// while amortizing SetReadDeadline calls on hot loops with coarse (>= 1s) timeouts.
func (c *Client) ensureReadDeadlineFor(deadline time.Time, origTimeout time.Duration) error {
	if deadline.IsZero() {
		if !c.lastDeadline.IsZero() {
			if err := c.conn.SetReadDeadline(time.Time{}); err != nil {
				return err
			}
			c.lastDeadline = time.Time{}
		}
		return nil
	}
	if origTimeout >= time.Second {
		slack := origTimeout / 20
		if slack > 50*time.Millisecond {
			slack = 50 * time.Millisecond
		}
		// Reuse existing deadline ONLY when it is >= deadline (never fires early)
		// and within [deadline, deadline + slack] (bounded <= 50ms overshoot).
		if !c.lastDeadline.IsZero() && !c.lastDeadline.Before(deadline) && !c.lastDeadline.After(deadline.Add(slack)) {
			return nil
		}
		dl := deadline.Add(slack)
		if err := c.conn.SetReadDeadline(dl); err != nil {
			return err
		}
		c.lastDeadline = dl
		return nil
	}
	// Exact total deadline for sub-second timeouts (never extended on partial reads).
	if !c.lastDeadline.Equal(deadline) {
		if err := c.conn.SetReadDeadline(deadline); err != nil {
			return err
		}
		c.lastDeadline = deadline
	}
	return nil
}

// accountCreditNoDrop updates credit counters and sends OpCredit when threshold is reached.
// If SendCredits fails, counters are NOT zeroed and the already-received message is NOT lost (sec#20).
func (c *Client) accountCreditNoDrop(subID uint32, payloadLen int) {
	if !c.autoCredit {
		return
	}
	tr, ok := c.subCredits[subID]
	if !ok {
		return
	}
	tr.consumedMsgs++
	tr.consumedBytes += uint64(payloadLen)
	threshold := tr.window / 2
	if threshold == 0 {
		threshold = 1
	}
	if tr.consumedMsgs >= threshold {
		msgs := tr.consumedMsgs
		bytes := tr.consumedBytes
		minBytes := uint64(msgs) * 64 * 1024
		if bytes < minBytes {
			bytes = minBytes
		}
		if err := c.SendCredits(subID, msgs, bytes); err == nil {
			tr.consumedMsgs = 0
			tr.consumedBytes = 0
		}
	}
}

func (c *Client) sendFrame(hdr FrameHeader, payload []byte) error {
	n, err := encodeFrame(hdr, payload, c.txBuf)
	if err != nil {
		return err
	}
	return c.writeAll(c.txBuf[:n])
}

func (c *Client) sendFrameWithExt(hdr FrameHeader, extBlock, payload []byte) error {
	n, err := encodeFrameWithExt(hdr, extBlock, payload, c.txBuf)
	if err != nil {
		return err
	}
	return c.writeAll(c.txBuf[:n])
}

func (c *Client) ensureWriteDeadline() error {
	wt := c.opts.WriteTimeout
	if wt <= 0 {
		return nil
	}
	now := time.Now()
	slack := 100 * time.Millisecond
	if !c.lastWriteDeadline.IsZero() && c.lastWriteDeadline.After(now.Add(wt/2)) && !c.lastWriteDeadline.After(now.Add(wt+slack)) {
		return nil
	}
	dl := now.Add(wt + slack)
	if err := c.conn.SetWriteDeadline(dl); err != nil {
		return err
	}
	c.lastWriteDeadline = dl
	return nil
}

func (c *Client) writeAll(buf []byte) error {
	if err := c.ensureWriteDeadline(); err != nil {
		return err
	}
	written := 0
	for written < len(buf) {
		k, err := c.conn.Write(buf[written:])
		if err != nil {
			c.lastWriteDeadline = time.Time{}
			return err
		}
		written += k
	}
	return nil
}

func (c *Client) readControlFrame(expected Opcode) (FrameHeader, []byte, error) {
	deadline := time.Now().Add(c.opts.ControlTimeout)
	for {
		hdr, extRaw, payload, ok, err := c.tryDecodeBuffered()
		if err != nil {
			c.markBroken()
			return FrameHeader{}, nil, err
		}
		if ok {
			switch hdr.Opcode {
			case expected:
				return hdr, payload, nil
			case OpDeliver:
				msg, ready, derr := c.handleDeliveryFrame(hdr, extRaw, payload)
				if derr != nil {
					c.markBroken()
					return FrameHeader{}, nil, derr
				}
				if ready {
					if len(c.bufferedMsgs) >= c.opts.MaxBufferedMsgs {
						c.markBroken()
						return FrameHeader{}, nil, ErrDeliveryBufferFull
					}
					c.bufferedMsgs = append(c.bufferedMsgs, msg)
				}
				if !time.Now().Before(deadline) {
					c.markBroken()
					return FrameHeader{}, nil, &timeoutError{}
				}
				continue
			case OpCancelNotify:
				// Server-pushed cancellation notice: ignore cleanly without desyncing control RPC.
				if !time.Now().Before(deadline) {
					c.markBroken()
					return FrameHeader{}, nil, &timeoutError{}
				}
				continue
			case OpNotLeader:
				return FrameHeader{}, nil, &NotLeaderError{
					LeaderID:   hdr.Aux,
					LeaderAddr: string(payload),
				}
			case OpError:
				return FrameHeader{}, nil, &BrokerError{Code: hdr.Aux}
			default:
				c.markBroken()
				return FrameHeader{}, nil, fmt.Errorf("zro: unexpected opcode 0x%02x (expected 0x%02x)", hdr.Opcode, expected)
			}
		}

		if !time.Now().Before(deadline) {
			c.markBroken()
			return FrameHeader{}, nil, &timeoutError{}
		}
		if err := c.ensureReadDeadlineFor(deadline, c.opts.ControlTimeout); err != nil {
			c.markBroken()
			return FrameHeader{}, nil, err
		}
		n, err := c.conn.Read(c.readChunk[:])
		if n > 0 {
			c.rxBuf = append(c.rxBuf, c.readChunk[:n]...)
			continue
		}
		if err != nil {
			c.lastDeadline = time.Time{}
			c.markBroken()
			return FrameHeader{}, nil, err
		}
		c.markBroken()
		return FrameHeader{}, nil, io.EOF
	}
}

type timeoutError struct{}

func (e *timeoutError) Error() string   { return "zro: control frame read timed out" }
func (e *timeoutError) Timeout() bool   { return true }
func (e *timeoutError) Temporary() bool { return true }

func (c *Client) tryDecodeBuffered() (FrameHeader, []byte, []byte, bool, error) {
	if c.rxPos >= len(c.rxBuf) {
		return FrameHeader{}, nil, nil, false, nil
	}
	hdr, extSlice, payloadSlice, consumed, err := decodeFrameWithExt(c.rxBuf[c.rxPos:])
	if errors.Is(err, ErrIncompleteFrame) {
		return FrameHeader{}, nil, nil, false, nil
	}
	if err != nil {
		// Clear buffer so the client never wedges on corrupt bytes (sec#21).
		c.rxBuf = c.rxBuf[:0]
		c.rxPos = 0
		return FrameHeader{}, nil, nil, false, err
	}
	var extCopy []byte
	if len(extSlice) > 0 {
		extCopy = make([]byte, len(extSlice))
		copy(extCopy, extSlice)
	}
	var payload []byte
	if len(payloadSlice) > 0 {
		payload = make([]byte, len(payloadSlice))
		copy(payload, payloadSlice)
	}
	c.rxPos += consumed
	if c.rxPos == len(c.rxBuf) {
		c.rxBuf = c.rxBuf[:0]
		c.rxPos = 0
	} else if c.rxPos >= 65536 {
		rem := copy(c.rxBuf, c.rxBuf[c.rxPos:])
		c.rxBuf = c.rxBuf[:rem]
		c.rxPos = 0
	}
	return hdr, extCopy, payload, true, nil
}
