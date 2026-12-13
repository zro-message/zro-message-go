package zro

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Helper: encode a raw frame for mock server tests.
func mustEncodeFrame(t *testing.T, hdr FrameHeader, extBlock, payload []byte) []byte {
	t.Helper()
	buf := make([]byte, HeaderLen+len(extBlock)+len(payload))
	n, err := encodeFrameWithExt(hdr, extBlock, payload, buf)
	if err != nil {
		t.Fatalf("encodeFrameWithExt: %v", err)
	}
	return buf[:n]
}

// Helper: read one complete ZROv1 frame from a net.Conn.
func readOneFrame(conn net.Conn) (FrameHeader, []byte, []byte, error) {
	var buf []byte
	tmp := make([]byte, 4096)
	for {
		if len(buf) >= HeaderLen {
			hdr, extRaw, payload, consumed, err := decodeFrameWithExt(buf)
			if err == nil {
				_ = consumed
				return hdr, append([]byte(nil), extRaw...), append([]byte(nil), payload...), nil
			}
			if !errors.Is(err, ErrIncompleteFrame) {
				return FrameHeader{}, nil, nil, err
			}
		}
		n, err := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
		}
		if err != nil {
			return FrameHeader{}, nil, nil, err
		}
	}
}

// --- sec#16 & sec#17: UUIDv7 CSPRNG, negative clock, 48-bit bounds, strict ParseUUIDv7 ---

func TestUUIDv7_NegativeClockAnd48BitBounds(t *testing.T) {
	var st atomic.Uint64

	// Pre-1970 negative timestamps must clamp to 1 and remain valid UUIDv7.
	for _, rawMs := range []int64{math.MinInt64, -1_000_000, -1, 0} {
		u := newUUIDv7At(rawMs, &st)
		if !u.IsValidV7() {
			t.Fatalf("expected valid UUIDv7 for rawMs=%d, got %s", rawMs, u)
		}
		if u.TimestampMs() == 0 || u.TimestampMs() > maxUUIDv7Ts48 {
			t.Fatalf("unexpected ts=%d for rawMs=%d", u.TimestampMs(), rawMs)
		}
	}

	// Overflow beyond 48-bit max must clamp to maxUUIDv7Ts48 and never wrap to 0.
	var stMax atomic.Uint64
	over := int64(maxUUIDv7Ts48) + 10_000
	for i := 0; i < 5000; i++ {
		u := newUUIDv7At(over, &stMax)
		if !u.IsValidV7() {
			t.Fatalf("UUIDv7 invalid at 48-bit saturation iter %d", i)
		}
		if u.TimestampMs() != maxUUIDv7Ts48 {
			t.Fatalf("expected ts=%d, got %d", maxUUIDv7Ts48, u.TimestampMs())
		}
	}

	// Large backward NTP jump (>60s) must reset rather than drifting unboundedly.
	var stDrift atomic.Uint64
	_ = newUUIDv7At(2_000_000_000_000, &stDrift)
	uBack := newUUIDv7At(1_700_000_000_000, &stDrift)
	if !uBack.IsValidV7() || uBack.TimestampMs() != 1_700_000_000_000 {
		t.Fatalf("expected drift reset to 1700000000000, got %d", uBack.TimestampMs())
	}
}

func TestUUIDv7_StrictParseHyphens(t *testing.T) {
	u := NewUUIDv7()
	canonical := u.String()
	compact := canonical[0:8] + canonical[9:13] + canonical[14:18] + canonical[19:23] + canonical[24:36]

	if p, err := ParseUUIDv7(canonical); err != nil || p != u {
		t.Fatalf("canonical parse failed: %v", err)
	}
	if p, err := ParseUUIDv7(compact); err != nil || p != u {
		t.Fatalf("compact 32-hex parse failed: %v", err)
	}

	invalid := []string{
		"---" + compact,
		canonical[0:7] + "-" + canonical[7:8] + canonical[9:13] + "-" + canonical[14:18] + "-" + canonical[19:23] + "-" + canonical[24:36],
		compact[0:10] + "-" + compact[10:],
		canonical + "-",
		"",
	}
	for _, s := range invalid {
		if _, err := ParseUUIDv7(s); !errors.Is(err, ErrInvalidUUIDv7) {
			t.Fatalf("expected ErrInvalidUUIDv7 for %q, got %v", s, err)
		}
	}
}

func TestUUIDv7_CSPRNGTailUniqueness(t *testing.T) {
	seen := make(map[[8]byte]struct{}, 1024)
	for i := 0; i < 1024; i++ {
		u := NewUUIDv7()
		var tail [8]byte
		copy(tail[:], u[8:16])
		if _, dup := seen[tail]; dup {
			t.Fatalf("unexpected duplicate 62-bit CSPRNG tail at iter %d", i)
		}
		seen[tail] = struct{}{}
	}
}

// --- sec#11: Control-frame correlation, bounded buffer, timeout broken, OpCancelNotify, OpNotLeader ---

func TestControlCorrelation_UUIDMismatchMarksBroken(t *testing.T) {
	cConn, sConn := net.Pipe()
	defer func() { _ = cConn.Close(); _ = sConn.Close() }()

	cli := newClient(cConn, "", false, nil, ClientOptions{ControlTimeout: time.Second})
	cli.subjectCache["orders.a"] = 7

	go func() {
		// Read Cancel frame, reply with wrong MsgUUID!
		hdr, _, _, err := readOneFrame(sConn)
		if err != nil {
			return
		}
		wrongID := NewUUIDv7()
		resp := mustEncodeFrame(t, FrameHeader{
			Opcode:    OpCancelAck,
			SubjectID: hdr.SubjectID,
			MsgUUID:   wrongID,
			Aux:       0,
		}, nil, nil)
		_, _ = sConn.Write(resp)
	}()

	reqID := NewUUIDv7()
	if _, err := cli.Cancel("orders.a", reqID); err == nil {
		t.Fatal("expected error on CancelAck UUID mismatch")
	}
	if !cli.IsBroken() {
		t.Fatal("expected client to be marked broken after UUID mismatch")
	}
	if _, err := cli.Ping(); !errors.Is(err, ErrConnectionBroken) {
		t.Fatalf("expected ErrConnectionBroken on subsequent call, got %v", err)
	}
}

func TestControlCorrelation_BoundedDeliveryBufferOverflow(t *testing.T) {
	cConn, sConn := net.Pipe()
	defer func() { _ = cConn.Close(); _ = sConn.Close() }()

	cli := newClient(cConn, "", false, nil, ClientOptions{
		ControlTimeout:  time.Second,
		MaxBufferedMsgs: 3,
	})

	go func() {
		_, _, _, _ = readOneFrame(sConn) // read Ping
		// Flood 4 OpDeliver frames before sending Pong
		for i := 0; i < 4; i++ {
			f := mustEncodeFrame(t, FrameHeader{
				Opcode:    OpDeliver,
				SubjectID: 1,
				MsgUUID:   NewUUIDv7(),
				Aux:       1,
			}, nil, []byte("msg"))
			_, _ = sConn.Write(f)
		}
	}()

	if _, err := cli.Ping(); !errors.Is(err, ErrDeliveryBufferFull) {
		t.Fatalf("expected ErrDeliveryBufferFull, got %v", err)
	}
	if !cli.IsBroken() {
		t.Fatal("expected client marked broken on delivery buffer overflow")
	}
}

func TestControlCorrelation_TimeoutMarksBrokenPreventsSubjectCachePoisoning(t *testing.T) {
	cConn, sConn := net.Pipe()
	defer func() { _ = cConn.Close(); _ = sConn.Close() }()

	cli := newClient(cConn, "", false, nil, ClientOptions{
		ControlTimeout: 80 * time.Millisecond,
	})

	go func() {
		// Read first RegSubject("foo"), delay reply past timeout
		_, _, _, _ = readOneFrame(sConn)
		time.Sleep(150 * time.Millisecond)
		f := mustEncodeFrame(t, FrameHeader{Opcode: OpRegSubjectAck, SubjectID: 99}, nil, nil)
		_, _ = sConn.Write(f)
	}()

	if _, err := cli.RegisterSubject("foo"); err == nil {
		t.Fatal("expected timeout error on RegisterSubject(foo)")
	}
	if !cli.IsBroken() {
		t.Fatal("expected client marked broken after control timeout")
	}
	// Calling RegisterSubject("bar") must fail with ErrConnectionBroken instead of consuming foo's late ACK.
	if _, err := cli.RegisterSubject("bar"); !errors.Is(err, ErrConnectionBroken) {
		t.Fatalf("expected ErrConnectionBroken, got %v", err)
	}
}

func TestControlCorrelation_CancelNotifyDoesNotDesync(t *testing.T) {
	cConn, sConn := net.Pipe()
	defer func() { _ = cConn.Close(); _ = sConn.Close() }()

	cli := newClient(cConn, "", false, nil, ClientOptions{ControlTimeout: time.Second})

	go func() {
		hdr, _, _, err := readOneFrame(sConn)
		if err != nil {
			return
		}
		// Push an async OpCancelNotify ahead of OpPong
		notify := mustEncodeFrame(t, FrameHeader{
			Opcode:    OpCancelNotify,
			SubjectID: 1,
			MsgUUID:   NewUUIDv7(),
		}, nil, nil)
		pong := mustEncodeFrame(t, FrameHeader{Opcode: OpPong, Aux: hdr.Aux}, nil, nil)
		_, _ = sConn.Write(append(notify, pong...))
	}()

	if _, err := cli.Ping(); err != nil {
		t.Fatalf("expected Ping to ignore OpCancelNotify cleanly, got %v", err)
	}
}

func TestNextMessage_HandlesNotLeader(t *testing.T) {
	cConn, sConn := net.Pipe()
	defer func() { _ = cConn.Close(); _ = sConn.Close() }()

	cli := newClient(cConn, "", false, nil, ClientOptions{})
	go func() {
		f := mustEncodeFrame(t, FrameHeader{
			Opcode: OpNotLeader,
			Aux:    2,
		}, nil, []byte("127.0.0.1:4223"))
		_, _ = sConn.Write(f)
	}()

	_, err := cli.NextMessage(time.Second)
	var nl *NotLeaderError
	if !errors.As(err, &nl) || nl.LeaderID != 2 || nl.LeaderAddr != "127.0.0.1:4223" {
		t.Fatalf("expected NotLeaderError(2, 127.0.0.1:4223), got %v", err)
	}
}

// --- sec#12: Total deadlines (no 50% early timeout, no infinite trickle extension) ---

func TestTimeout_NextMessageNoEarlyTimeout(t *testing.T) {
	cConn, sConn := net.Pipe()
	defer func() { _ = cConn.Close(); _ = sConn.Close() }()

	cli := newClient(cConn, "", false, nil, ClientOptions{})

	// First call: receive a message after 450ms with a 1s timeout.
	go func() {
		time.Sleep(450 * time.Millisecond)
		f := mustEncodeFrame(t, FrameHeader{
			Opcode:    OpDeliver,
			SubjectID: 1,
			MsgUUID:   NewUUIDv7(),
			Aux:       1,
		}, nil, []byte("hello"))
		_, _ = sConn.Write(f)
	}()

	msg, err := cli.NextMessage(1 * time.Second)
	if err != nil || msg == nil {
		t.Fatalf("first NextMessage failed: msg=%v err=%v", msg, err)
	}

	// Second call immediately after: timeout=1s must NOT fire early at ~550ms!
	t0 := time.Now()
	msg2, err2 := cli.NextMessage(1 * time.Second)
	elapsed := time.Since(t0)
	if err2 != nil || msg2 != nil {
		t.Fatalf("expected (nil, nil) timeout, got msg=%v err=%v", msg2, err2)
	}
	if elapsed < 950*time.Millisecond {
		t.Fatalf("NextMessage(1s) fired early at %v (50%% early timeout bug)", elapsed)
	}
	if elapsed > 1250*time.Millisecond {
		t.Fatalf("NextMessage(1s) overshot too much: %v", elapsed)
	}
}

func TestTimeout_NextMessageTotalDeadlineUnderTrickle(t *testing.T) {
	cConn, sConn := net.Pipe()
	defer func() { _ = cConn.Close(); _ = sConn.Close() }()

	cli := newClient(cConn, "", false, nil, ClientOptions{})

	// Trickle 1 byte every 30ms for 400ms (incomplete frame).
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		ticker := time.NewTicker(30 * time.Millisecond)
		defer ticker.Stop()
		frame := mustEncodeFrame(t, FrameHeader{
			Opcode:    OpDeliver,
			SubjectID: 1,
			MsgUUID:   NewUUIDv7(),
			Aux:       1,
		}, nil, make([]byte, 200))
		for i := 0; i < len(frame); i++ {
			select {
			case <-stop:
				return
			case <-ticker.C:
				_, _ = sConn.Write(frame[i : i+1])
			}
		}
	}()

	t0 := time.Now()
	msg, err := cli.NextMessage(150 * time.Millisecond)
	elapsed := time.Since(t0)
	if err != nil || msg != nil {
		t.Fatalf("expected (nil, nil) on total deadline, got msg=%v err=%v", msg, err)
	}
	if elapsed > 300*time.Millisecond {
		t.Fatalf("NextMessage(150ms) extended past total deadline under trickled bytes: %v", elapsed)
	}
}

// --- sec#18: ConnectTLS(addr, nil) no nil-pointer panic ---

func TestConnectTLS_NilConfigNoPanic(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close() // closed port

	// Must return a dial error, NEVER panic on nil tlsConfig.
	_, err = ConnectTLS(addr, nil)
	if err == nil {
		t.Fatal("expected dial error on closed port")
	}
}

// --- sec#20: Auto-credit does not drop received message on SendCredits failure ---

type failWriteConn struct {
	net.Conn
	failWrites atomic.Bool
}

func (f *failWriteConn) Write(p []byte) (int, error) {
	if f.failWrites.Load() {
		return 0, errors.New("simulated write failure")
	}
	return f.Conn.Write(p)
}

func TestAutoCredit_NoMessageLossOnSendCreditsFailure(t *testing.T) {
	cConn, sConn := net.Pipe()
	defer func() { _ = cConn.Close(); _ = sConn.Close() }()

	fw := &failWriteConn{Conn: cConn}
	fw.failWrites.Store(true)

	cli := newClient(fw, "", false, nil, ClientOptions{})
	cli.subCredits[1] = &subCreditTracker{window: 2} // threshold = 1

	go func() {
		f := mustEncodeFrame(t, FrameHeader{
			Opcode:    OpDeliver,
			SubjectID: 1,
			MsgUUID:   NewUUIDv7(),
			Aux:       1,
		}, nil, []byte("precious-payload"))
		_, _ = sConn.Write(f)
	}()

	msg, err := cli.NextMessage(time.Second)
	if err != nil || msg == nil {
		t.Fatalf("message was lost when SendCredits failed: msg=%v err=%v", msg, err)
	}
	if string(msg.Payload) != "precious-payload" {
		t.Fatalf("unexpected payload: %q", msg.Payload)
	}
	if cli.subCredits[1].consumedMsgs != 1 {
		t.Fatalf("expected consumedMsgs=1 retained for retry, got %d", cli.subCredits[1].consumedMsgs)
	}
}

// --- sec#21: Corrupt frame does not wedge buffer; AutoReconnect clears subjectCache & resubscribes ---

func TestCorruptFrame_DoesNotWedgeBuffer(t *testing.T) {
	cConn, sConn := net.Pipe()
	defer func() { _ = cConn.Close(); _ = sConn.Close() }()

	cli := newClient(cConn, "", false, nil, ClientOptions{})
	go func() {
		// Write 48 bytes with invalid magic
		_, _ = sConn.Write(make([]byte, HeaderLen))
	}()

	_, err := cli.NextMessage(time.Second)
	if !errors.Is(err, ErrInvalidMagic) {
		t.Fatalf("expected ErrInvalidMagic, got %v", err)
	}
	if len(cli.rxBuf) != 0 || !cli.IsBroken() {
		t.Fatalf("expected rxBuf cleared and client marked broken; rxBuf=%d broken=%v", len(cli.rxBuf), cli.IsBroken())
	}
}

func TestAutoReconnect_ClearsSubjectCacheAndResubscribes(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	var connCount atomic.Int32
	var resubCount atomic.Int32
	var authCount atomic.Int32

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			id := connCount.Add(1)
			go func(c net.Conn, cid int32) {
				defer func() { _ = c.Close() }()
				for {
					hdr, _, payload, err := readOneFrame(c)
					if err != nil {
						return
					}
					switch hdr.Opcode {
					case OpAuth:
						authCount.Add(1)
						_, _ = c.Write(mustEncodeFrame(t, FrameHeader{Opcode: OpAuthAck, SubjectID: 1, Aux: 0}, nil, nil))
					case OpSub:
						if cid >= 2 {
							resubCount.Add(1)
						}
						_, _ = c.Write(mustEncodeFrame(t, FrameHeader{Opcode: OpSub, Aux: hdr.Aux}, nil, nil))
					case OpRegSubject:
						// Return different subject IDs across reconnects to prove cache was invalidated.
						sid := uint32(10 * cid)
						_ = payload
						_, _ = c.Write(mustEncodeFrame(t, FrameHeader{Opcode: OpRegSubjectAck, SubjectID: sid}, nil, nil))
					case OpPing:
						if cid == 1 {
							// Force disconnect on first ping
							return
						}
						_, _ = c.Write(mustEncodeFrame(t, FrameHeader{Opcode: OpPong, Aux: hdr.Aux}, nil, nil))
					}
				}
			}(conn, id)
		}
	}()

	cli, err := ConnectWithOptions(ln.Addr().String(), ClientOptions{
		AuthToken:     "secret",
		AutoReconnect: true,
	})
	if err != nil {
		t.Fatalf("ConnectWithOptions: %v", err)
	}
	defer func() { _ = cli.Close() }()

	sid1, err := cli.RegisterSubject("orders.live")
	if err != nil || sid1 != 10 {
		t.Fatalf("expected sid1=10, got %d err=%v", sid1, err)
	}
	if _, err := cli.Subscribe("orders.>", 128); err != nil {
		t.Fatalf("Subscribe: %v", err)
	}

	// Heartbeat hits conn 1 -> server closes -> AutoReconnect dials conn 2 -> re-auths & resubscribes!
	if _, err := cli.Heartbeat(); err != nil {
		t.Fatalf("Heartbeat after auto-reconnect failed: %v", err)
	}
	if authCount.Load() < 2 {
		t.Fatalf("expected re-auth on reconnect, authCount=%d", authCount.Load())
	}
	if resubCount.Load() != 1 {
		t.Fatalf("expected 1 resubscribe on reconnect, got %d", resubCount.Load())
	}
	sid2, err := cli.RegisterSubject("orders.live")
	if err != nil || sid2 != 20 {
		t.Fatalf("expected refreshed sid2=20 after subjectCache invalidation, got %d err=%v", sid2, err)
	}
}

// --- sec#14: PublishBatch & Client-Side Chunking + Bounded Reassembly ---

func TestPublishBatch_EncodingAndAutoSplitting(t *testing.T) {
	cConn, sConn := net.Pipe()
	defer func() { _ = cConn.Close(); _ = sConn.Close() }()

	cli := newClient(cConn, "", false, nil, ClientOptions{})
	cli.subjectCache["batch.subj"] = 42

	var framesReceived atomic.Int32
	var totalMsgs atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 2; i++ {
			hdr, _, payload, err := readOneFrame(sConn)
			if err != nil {
				return
			}
			if hdr.Opcode != OpPubBatch || hdr.SubjectID != 42 {
				return
			}
			framesReceived.Add(1)
			totalMsgs.Add(int32(hdr.Aux))
			// Validate batch body structure
			pos := 0
			for j := uint32(0); j < hdr.Aux; j++ {
				plen := int(binary.LittleEndian.Uint32(payload[pos : pos+4]))
				pos += BatchEntryHeaderLen + plen
			}
			if pos != len(payload) {
				return
			}
		}
	}()

	// 3 messages of 30 KiB each = 90 KiB -> must split cleanly into 2 OpPubBatch frames.
	msgs := []BatchMessage{
		{Payload: bytes.Repeat([]byte("a"), 30_000), Category: CategoryBroadcast},
		{Payload: bytes.Repeat([]byte("b"), 30_000), Category: CategoryOneToOne},
		{Payload: bytes.Repeat([]byte("c"), 30_000), Category: MaxConsumers(3)},
	}
	ids, err := cli.PublishBatch("batch.subj", msgs, TierEphemeral, 2, true)
	if err != nil {
		t.Fatalf("PublishBatch: %v", err)
	}
	if len(ids) != 3 {
		t.Fatalf("expected 3 UUIDs, got %d", len(ids))
	}
	<-done
	if framesReceived.Load() != 2 || totalMsgs.Load() != 3 {
		t.Fatalf("expected 2 batch frames / 3 msgs, got %d / %d", framesReceived.Load(), totalMsgs.Load())
	}
}

func TestChunking_PublishAndBoundedReassembly(t *testing.T) {
	cConn, sConn := net.Pipe()
	defer func() { _ = cConn.Close(); _ = sConn.Close() }()

	cli := newClient(cConn, "", false, nil, ClientOptions{
		MaxReassemblyBytes: 512 * 1024,
	})
	cli.subjectCache["big.payload"] = 5

	// Echo server: reads all 4 chunks first (avoiding synchronous net.Pipe write deadlock),
	// then echoes each OpPub frame back as an OpDeliver preserving ExtHeaders + flagChunked.
	go func() {
		var frames [][]byte
		for i := 0; i < 4; i++ {
			hdr, extRaw, payload, err := readOneFrame(sConn)
			if err != nil {
				return
			}
			var extBlock []byte
			if hdr.Flags.HasExt() {
				extBlock = make([]byte, 2+len(extRaw))
				binary.LittleEndian.PutUint16(extBlock[0:2], uint16(len(extRaw)))
				copy(extBlock[2:], extRaw)
			}
			deliv := mustEncodeFrame(t, FrameHeader{
				Opcode:       OpDeliver,
				Flags:        hdr.Flags,
				SubjectID:    hdr.SubjectID,
				MsgUUID:      hdr.MsgUUID,
				DeliverAtMs:  hdr.DeliverAtMs,
				MaxConsumers: hdr.MaxConsumers,
				Aux:          1,
			}, extBlock, payload)
			frames = append(frames, deliv)
		}
		for _, f := range frames {
			_, _ = sConn.Write(f)
		}
	}()

	large := make([]byte, 200*1024+13) // > 3 chunks
	for i := range large {
		large[i] = byte(i * 31)
	}

	pubID, err := cli.Publish("big.payload", large, BroadcastOpts())
	if err != nil {
		t.Fatalf("chunked Publish: %v", err)
	}

	msg, err := cli.NextMessage(2 * time.Second)
	if err != nil || msg == nil {
		t.Fatalf("NextMessage reassembly failed: msg=%v err=%v", msg, err)
	}
	if msg.MsgUUID != pubID {
		t.Fatalf("reassembled MsgUUID mismatch: got %s want %s", msg.MsgUUID, pubID)
	}
	if !bytes.Equal(msg.Payload, large) {
		t.Fatalf("reassembled payload mismatch: got %d bytes want %d bytes", len(msg.Payload), len(large))
	}

	// Verify bounded reassembly rejects oversized incomplete transfers.
	smallReasm := newChunkReassembler(1, 1024, time.Minute)
	hdr := FrameHeader{Opcode: OpDeliver, SubjectID: 1, MsgUUID: NewUUIDv7(), Aux: 1}
	_, _, err = smallReasm.push(hdr, ChunkMeta{TransferID: 1, ChunkIdx: 0, TotalChunks: 2, TotalLen: 4096}, make([]byte, 2048))
	if !errors.Is(err, ErrReassemblyBufferFull) {
		t.Fatalf("expected ErrReassemblyBufferFull, got %v", err)
	}
}

// --- sec#5 & sec#13: ClusterClient Auth, Fail-Fast, NotLeader hint, Concurrency Safety ---

func encodeTestTopology(selfID uint32, nodes []NodeInfo, parts []PartitionInfo) []byte {
	var buf []byte
	buf = binary.LittleEndian.AppendUint32(buf, selfID)
	buf = binary.LittleEndian.AppendUint16(buf, uint16(len(parts)))
	buf = binary.LittleEndian.AppendUint16(buf, uint16(len(nodes)))
	for _, n := range nodes {
		buf = binary.LittleEndian.AppendUint32(buf, n.NodeID)
		buf = binary.LittleEndian.AppendUint16(buf, uint16(len(n.ClientAddr)))
		buf = append(buf, n.ClientAddr...)
	}
	buf = binary.LittleEndian.AppendUint16(buf, uint16(len(parts)))
	for _, p := range parts {
		buf = binary.LittleEndian.AppendUint16(buf, p.PartitionID)
		buf = binary.LittleEndian.AppendUint32(buf, p.LeaderID)
		buf = binary.LittleEndian.AppendUint64(buf, p.Term)
	}
	return buf
}

func TestClusterClient_AuthAndFailFastOnNonRetryableErrors(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	addr := ln.Addr().String()

	var pubAttempts atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				for {
					hdr, _, payload, err := readOneFrame(c)
					if err != nil {
						return
					}
					switch hdr.Opcode {
					case OpAuth:
						if string(payload) == "good-token" {
							_, _ = c.Write(mustEncodeFrame(t, FrameHeader{Opcode: OpAuthAck, SubjectID: 1, Aux: 0}, nil, nil))
						} else {
							_, _ = c.Write(mustEncodeFrame(t, FrameHeader{Opcode: OpAuthAck, Aux: 401}, nil, nil))
						}
					case OpClusterTopology:
						topo := encodeTestTopology(1, []NodeInfo{{NodeID: 1, ClientAddr: addr}}, []PartitionInfo{{PartitionID: 0, LeaderID: 1, Term: 1}})
						_, _ = c.Write(mustEncodeFrame(t, FrameHeader{Opcode: OpClusterTopologyAck}, nil, topo))
					case OpRegSubject:
						_, _ = c.Write(mustEncodeFrame(t, FrameHeader{Opcode: OpRegSubjectAck, SubjectID: 1}, nil, nil))
					case OpPub:
						pubAttempts.Add(1)
						// Return 429 Quota Exceeded
						_, _ = c.Write(mustEncodeFrame(t, FrameHeader{Opcode: OpError, Aux: 429}, nil, nil))
					}
				}
			}(conn)
		}
	}()

	// Bad auth token must fail fast with 401.
	_, err = ConnectClusterWithOptions([]string{addr}, ClusterOptions{AuthToken: "bad"})
	var be *BrokerError
	if !errors.As(err, &be) || be.Code != 401 {
		t.Fatalf("expected BrokerError(401), got %v", err)
	}

	// Good auth token connects; 429 must fail fast in 1 attempt (not 25!).
	cc, err := ConnectClusterWithOptions([]string{addr}, ClusterOptions{AuthToken: "good-token"})
	if err != nil {
		t.Fatalf("ConnectClusterWithOptions: %v", err)
	}
	defer func() { _ = cc.Close() }()

	_, _, err = cc.PublishQuorum("orders.quota", []byte("x"), BroadcastOpts())
	if !errors.As(err, &be) || be.Code != 429 {
		t.Fatalf("expected BrokerError(429), got %v", err)
	}
	if pubAttempts.Load() != 1 {
		t.Fatalf("expected fail-fast 1 attempt on 429, got %d attempts", pubAttempts.Load())
	}
}

func TestClusterClient_NotLeaderHintDirectRoutingAndConcurrency(t *testing.T) {
	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen1: %v", err)
	}
	defer func() { _ = ln1.Close() }()
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen2: %v", err)
	}
	defer func() { _ = ln2.Close() }()

	addr1 := ln1.Addr().String()
	addr2 := ln2.Addr().String()

	// Node 1 reports stale topology (leader=1, term=1) and returns NotLeader pointing to addr2.
	go func() {
		for {
			c, err := ln1.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				for {
					hdr, _, _, err := readOneFrame(conn)
					if err != nil {
						return
					}
					switch hdr.Opcode {
					case OpClusterTopology:
						topo := encodeTestTopology(1, []NodeInfo{{NodeID: 1, ClientAddr: addr1}, {NodeID: 2, ClientAddr: addr2}}, []PartitionInfo{{PartitionID: 0, LeaderID: 1, Term: 1}})
						_, _ = conn.Write(mustEncodeFrame(t, FrameHeader{Opcode: OpClusterTopologyAck}, nil, topo))
					case OpRegSubject:
						_, _ = conn.Write(mustEncodeFrame(t, FrameHeader{Opcode: OpRegSubjectAck, SubjectID: 1}, nil, nil))
					case OpPub:
						_, _ = conn.Write(mustEncodeFrame(t, FrameHeader{Opcode: OpNotLeader, Aux: 2}, nil, []byte(addr2)))
					}
				}
			}(c)
		}
	}()

	// Node 2 is the real leader (term=2) and ACKs Pub.
	go func() {
		for {
			c, err := ln2.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				for {
					hdr, _, _, err := readOneFrame(conn)
					if err != nil {
						return
					}
					switch hdr.Opcode {
					case OpClusterTopology:
						topo := encodeTestTopology(2, []NodeInfo{{NodeID: 1, ClientAddr: addr1}, {NodeID: 2, ClientAddr: addr2}}, []PartitionInfo{{PartitionID: 0, LeaderID: 2, Term: 2}})
						_, _ = conn.Write(mustEncodeFrame(t, FrameHeader{Opcode: OpClusterTopologyAck}, nil, topo))
					case OpRegSubject:
						_, _ = conn.Write(mustEncodeFrame(t, FrameHeader{Opcode: OpRegSubjectAck, SubjectID: 1}, nil, nil))
					case OpPub:
						_, _ = conn.Write(mustEncodeFrame(t, FrameHeader{Opcode: OpPubAck, SubjectID: hdr.SubjectID, MsgUUID: hdr.MsgUUID, Aux: 1}, nil, nil))
					}
				}
			}(c)
		}
	}()

	cc, err := ConnectCluster([]string{addr1})
	if err != nil {
		t.Fatalf("ConnectCluster: %v", err)
	}
	defer func() { _ = cc.Close() }()

	// Concurrent goroutines exercising ClusterClient (must pass `go test -race`).
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 5; i++ {
				if _, _, err := cc.PublishQuorum("orders.failover", []byte("ok"), BroadcastOpts()); err != nil {
					t.Errorf("PublishQuorum failed: %v", err)
				}
			}
		}()
	}
	wg.Wait()
}

// --- sec#22, #24, #25: bufferedMsgs nil-out, LeaderFor sparse/out-of-order, validation ---

func TestBufferedMsgs_NilsBackingArray(t *testing.T) {
	cli := &Client{
		bufferedMsgs: []*Message{
			{MsgUUID: NewUUIDv7(), Payload: []byte("one")},
			{MsgUUID: NewUUIDv7(), Payload: []byte("two")},
		},
	}
	backing := cli.bufferedMsgs
	msg, err := cli.NextMessage(time.Second)
	if err != nil || msg == nil || string(msg.Payload) != "one" {
		t.Fatalf("unexpected msg=%v err=%v", msg, err)
	}
	if backing[0] != nil {
		t.Fatal("expected backing[0] to be nilled out to prevent memory leak")
	}
}

func TestTopologySnapshot_LeaderForOutOfOrderAndSparse(t *testing.T) {
	topo := &TopologySnapshot{
		SelfNodeID:    1,
		NumPartitions: 16,
		Nodes: []NodeInfo{
			{NodeID: 1, ClientAddr: "10.0.0.1:4222"},
			{NodeID: 2, ClientAddr: "10.0.0.2:4222"},
		},
		Partitions: []PartitionInfo{
			{PartitionID: 10, LeaderID: 2, Term: 3},
			{PartitionID: 3, LeaderID: 1, Term: 2},
		},
	}
	lid, addr, ok := topo.LeaderFor(10)
	if !ok || lid != 2 || addr != "10.0.0.2:4222" {
		t.Fatalf("expected leader (2, 10.0.0.2:4222) for pid=10, got (%d, %s, %v)", lid, addr, ok)
	}
	if _, _, ok := topo.LeaderFor(0); ok {
		t.Fatal("expected ok=false for missing partition 0")
	}
}

func TestValidation_NegativeDelaySubMsDelayOpcodeAndUpdateMask(t *testing.T) {
	// Negative delay rejected
	if _, err := delayToDeliverAtMs(-10 * time.Millisecond); !errors.Is(err, ErrInvalidDelay) {
		t.Fatalf("expected ErrInvalidDelay, got %v", err)
	}
	// Sub-millisecond positive delay must round up to >= 1ms (not 0)
	ts, err := delayToDeliverAtMs(100 * time.Microsecond)
	if err != nil || ts == 0 {
		t.Fatalf("expected non-zero deliverAtMs for 100us delay, got ts=%d err=%v", ts, err)
	}

	// decodeFrame rejects unknown opcode (0x00 and 0x20)
	badOp := make([]byte, HeaderLen)
	badOp[0], badOp[1], badOp[2] = 'Z', 'R', 0x00
	if _, _, _, err := decodeFrame(badOp); !errors.Is(err, ErrUnknownOpcode) {
		t.Fatalf("expected ErrUnknownOpcode for 0x00, got %v", err)
	}
	badOp[2] = 0x20
	if _, _, _, err := decodeFrame(badOp); !errors.Is(err, ErrUnknownOpcode) {
		t.Fatalf("expected ErrUnknownOpcode for 0x20, got %v", err)
	}

	// decodeFrame rejects OpUpdate with empty mutation mask
	badUpd := make([]byte, HeaderLen)
	badUpd[0], badUpd[1], badUpd[2] = 'Z', 'R', byte(OpUpdate)
	u := NewUUIDv7()
	copy(badUpd[8:24], u[:])
	// Aux = 0 (no mutation bits)
	if _, _, _, err := decodeFrame(badUpd); !errors.Is(err, ErrInvalidUpdate) {
		t.Fatalf("expected ErrInvalidUpdate for empty OpUpdate mask, got %v", err)
	}

	// Client.Update rejects empty UpdateOptions BEFORE hitting the network (even with nil conn).
	cli := &Client{subjectCache: map[string]uint32{}}
	if _, err := cli.Update("orders.x", u, UpdateOptions{}); !errors.Is(err, ErrInvalidUpdate) {
		t.Fatalf("expected ErrInvalidUpdate before network call, got %v", err)
	}
}

var _ = io.EOF
