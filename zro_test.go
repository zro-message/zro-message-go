package zro

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func reservePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func startZrod(t *testing.T, extraArgs ...string) (string, func()) {
	t.Helper()
	return startZrodWith(t, 2, false, extraArgs...)
}

func zrodBinaryPath() string {
	if env := os.Getenv("ZROD_BIN"); env != "" {
		return env
	}
	return filepath.Join("..", "..", "target", "release", "zrod")
}

func startZrodWith(t *testing.T, shards int, pin bool, extraArgs ...string) (string, func()) {
	t.Helper()
	bin := zrodBinaryPath()
	if _, err := os.Stat(bin); err != nil {
		t.Skipf("zrod release binary not found at %s (run `cargo build --release -p zrod`): %v", bin, err)
	}
	addr := reservePort(t)
	args := []string{"--listen", addr, "--shards", fmt.Sprintf("%d", shards)}
	if !pin {
		args = append(args, "--no-pin")
	}
	args = append(args, extraArgs...)
	cmd := exec.Command(bin, args...)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start zrod: %v", err)
	}

	// Wait for TCP listen readiness
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 50*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return addr, func() {
				_ = cmd.Process.Signal(os.Interrupt)
				done := make(chan error, 1)
				go func() { done <- cmd.Wait() }()
				select {
				case <-done:
				case <-time.After(2 * time.Second):
					_ = cmd.Process.Kill()
					<-done
				}
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = cmd.Process.Kill()
	t.Fatalf("zrod did not listen on %s in time", addr)
	return "", nil
}

func startZrodCluster3(t *testing.T, walSync bool) ([]string, func()) {
	t.Helper()
	bin := zrodBinaryPath()
	if _, err := os.Stat(bin); err != nil {
		t.Skipf("zrod release binary not found at %s: %v", bin, err)
	}
	clientAddrs := make([]string, 3)
	raftAddrs := make([]string, 3)
	peerSpecs := make([]string, 3)
	for i := 0; i < 3; i++ {
		clientAddrs[i] = reservePort(t)
		raftAddrs[i] = reservePort(t)
		peerSpecs[i] = fmt.Sprintf("%d=%s=%s", i+1, clientAddrs[i], raftAddrs[i])
	}
	peersArg := strings.Join(peerSpecs, ",")
	root := t.TempDir()
	cmds := make([]*exec.Cmd, 3)
	for i := 0; i < 3; i++ {
		args := []string{
			"--listen", clientAddrs[i],
			"--shards", "1",
			"--no-pin",
			"--data-dir", filepath.Join(root, fmt.Sprintf("node-%d", i+1)),
			"--node-id", fmt.Sprintf("%d", i+1),
			"--peers", peersArg,
			"--partitions", "16",
		}
		if !walSync {
			args = append(args, "--no-wal-sync")
		}
		cmd := exec.Command(bin, args...)
		if err := cmd.Start(); err != nil {
			t.Fatalf("start node %d: %v", i+1, err)
		}
		cmds[i] = cmd
	}
	stopAll := func() {
		for _, cmd := range cmds {
			if cmd != nil && cmd.Process != nil {
				_ = cmd.Process.Signal(os.Interrupt)
			}
		}
		for _, cmd := range cmds {
			if cmd == nil {
				continue
			}
			done := make(chan error, 1)
			go func(c *exec.Cmd) { done <- c.Wait() }(cmd)
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				_ = cmd.Process.Kill()
				<-done
			}
		}
	}

	// Wait until all 3 nodes listen and all 16 partitions have elected a leader.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		cli, err := Connect(clientAddrs[0])
		if err == nil {
			topo, terr := cli.ClusterTopology()
			_ = cli.Close()
			if terr == nil && len(topo.Nodes) == 3 && len(topo.Partitions) == 16 {
				ready := true
				for _, p := range topo.Partitions {
					if p.LeaderID == 0 {
						ready = false
						break
					}
				}
				if ready {
					return clientAddrs, stopAll
				}
			}
		}
		time.Sleep(40 * time.Millisecond)
	}
	stopAll()
	t.Fatalf("3-node cluster did not elect leaders in time")
	return nil, nil
}

func TestUUIDv7MonotonicAndParse(t *testing.T) {
	prev := NewUUIDv7()
	if !prev.IsValidV7() {
		t.Fatalf("expected valid UUIDv7, got %s", prev)
	}
	for i := 0; i < 10000; i++ {
		cur := NewUUIDv7()
		if !cur.IsValidV7() {
			t.Fatalf("invalid UUIDv7 at %d", i)
		}
		if bytes.Compare(cur[:], prev[:]) <= 0 {
			t.Fatalf("UUIDv7 not strictly monotonic: %s <= %s", cur, prev)
		}
		prev = cur
	}
	parsed, err := ParseUUIDv7(prev.String())
	if err != nil || parsed != prev {
		t.Fatalf("roundtrip failed: err=%v parsed=%s want=%s", err, parsed, prev)
	}
}

func TestGoSDK_BroadcastOneToOneMaxConsumers(t *testing.T) {
	addr, stop := startZrod(t)
	defer stop()

	pub, err := Connect(addr)
	if err != nil {
		t.Fatalf("pub connect: %v", err)
	}
	defer pub.Close()

	rtt, err := pub.Ping()
	if err != nil {
		t.Fatalf("ping: %v", err)
	}
	t.Logf("Go -> zrod PING RTT: %v", rtt)

	subs := make([]*Client, 5)
	for i := range subs {
		s, err := Connect(addr)
		if err != nil {
			t.Fatalf("sub %d connect: %v", i, err)
		}
		defer s.Close()
		if _, err := s.Subscribe("go.flash.*", 1024); err != nil {
			t.Fatalf("sub %d subscribe: %v", i, err)
		}
		subs[i] = s
	}

	// 1. Broadcast with hardware Castagnoli CRC32C (bit-exact Rust interop!)
	bOpts := BroadcastOpts()
	bOpts.CRC = true
	bID, err := pub.Publish("go.flash.sale", []byte("hello-from-go"), bOpts)
	if err != nil {
		t.Fatalf("broadcast publish: %v", err)
	}
	for i, s := range subs {
		msg, err := s.NextMessage(2 * time.Second)
		if err != nil || msg == nil {
			t.Fatalf("sub %d recv broadcast: err=%v msg=%v", i, err, msg)
		}
		if msg.MsgUUID != bID || string(msg.Payload) != "hello-from-go" {
			t.Fatalf("sub %d mismatch: id=%s payload=%q", i, msg.MsgUUID, msg.Payload)
		}
	}

	// 2. 1-to-1 (OneToOne): 10 messages -> total across all 5 subs == 10
	for i := 0; i < 10; i++ {
		if _, err := pub.Publish("go.flash.job", []byte{byte(i)}, OneToOneOpts()); err != nil {
			t.Fatalf("1-to-1 pub: %v", err)
		}
	}
	total := 0
	for _, s := range subs {
		for {
			m, err := s.NextMessage(60 * time.Millisecond)
			if err != nil {
				t.Fatalf("1-to-1 recv: %v", err)
			}
			if m == nil {
				break
			}
			total++
		}
	}
	if total != 10 {
		t.Fatalf("expected 10 total 1-to-1 deliveries, got %d", total)
	}

	// 3. MaxConsumers(2) -> exactly 2 unique subscribers receive
	mcOpts := MaxConsumersOpts(2)
	mcOpts.CRC = true
	mcID, err := pub.Publish("go.flash.voucher", []byte("top-2-only"), mcOpts)
	if err != nil {
		t.Fatalf("max consumers pub: %v", err)
	}
	winners := 0
	for _, s := range subs {
		m, err := s.NextMessage(60 * time.Millisecond)
		if err != nil {
			t.Fatalf("mc recv: %v", err)
		}
		if m != nil {
			if m.MsgUUID != mcID || string(m.Payload) != "top-2-only" {
				t.Fatalf("unexpected mc msg: %+v", m)
			}
			winners++
		}
	}
	if winners != 2 {
		t.Fatalf("expected exactly 2 winners for MaxConsumers(2), got %d", winners)
	}
}

func TestGoSDK_ScheduledDelayCancelAndUpdate(t *testing.T) {
	addr, stop := startZrod(t)
	defer stop()

	pub, err := Connect(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer pub.Close()

	sub, err := Connect(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	if _, err := sub.Subscribe("go.sched.>", 1024); err != nil {
		t.Fatal(err)
	}

	// Schedule +250ms then CANCEL -> never delivered & UPDATE rejected as AlreadyCancelled
	cancelOpts := OneToOneOpts()
	cancelOpts.Delay = 250 * time.Millisecond
	cancelID, err := pub.Publish("go.sched.cancel", []byte("never"), cancelOpts)
	if err != nil {
		t.Fatal(err)
	}
	cAck, err := pub.Cancel("go.sched.cancel", cancelID)
	if err != nil || cAck.Status != CancelCancelled {
		t.Fatalf("cancel failed: err=%v ack=%+v", err, cAck)
	}
	uZombie, err := pub.Update("go.sched.cancel", cancelID, UpdateOptions{Payload: []byte("zombie")})
	if err != nil || uZombie.Status != UpdateAlreadyCancelled {
		t.Fatalf("expected UpdateAlreadyCancelled, got err=%v ack=%+v", err, uZombie)
	}

	// Schedule +400ms then UPDATE payload & delay to +120ms
	t0 := time.Now()
	updOpts := BroadcastOpts()
	updOpts.Delay = 400 * time.Millisecond
	updID, err := pub.Publish("go.sched.upd", []byte("v1-old"), updOpts)
	if err != nil {
		t.Fatal(err)
	}
	newDelay := 120 * time.Millisecond
	uAck, err := pub.Update("go.sched.upd", updID, UpdateOptions{
		Payload:           []byte("v2-updated-from-go"),
		Delay:             &newDelay,
		IfUndeliveredOnly: true,
		CRC:               true,
	})
	if err != nil || uAck.Status != UpdateUpdated {
		t.Fatalf("update failed: err=%v ack=%+v", err, uAck)
	}

	msg, err := sub.NextMessage(2 * time.Second)
	if err != nil || msg == nil {
		t.Fatalf("expected updated scheduled msg, err=%v", err)
	}
	elapsed := time.Since(t0)
	if msg.MsgUUID != updID || string(msg.Payload) != "v2-updated-from-go" {
		t.Fatalf("mismatch: id=%s payload=%q", msg.MsgUUID, msg.Payload)
	}
	if elapsed < 90*time.Millisecond || elapsed > 380*time.Millisecond {
		t.Fatalf("unexpected delivery timing: %v", elapsed)
	}
}

func TestGoSDK_DurableWALNackAndDLQ(t *testing.T) {
	dataDir := t.TempDir()
	addr, stop := startZrod(t, "--data-dir", dataDir, "--max-retries", "1")
	defer stop()

	pub, err := Connect(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer pub.Close()

	worker, err := Connect(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer worker.Close()
	if _, err := worker.Subscribe("go.jobs.pay", 1024); err != nil {
		t.Fatal(err)
	}

	dlq, err := Connect(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer dlq.Close()
	if _, err := dlq.Subscribe("dlq.>", 1024); err != nil {
		t.Fatal(err)
	}

	opts := OneToOneOpts()
	opts.CRC = true
	jobID, seq, err := pub.PublishDurable("go.jobs.pay", []byte("order-77"), opts)
	if err != nil || seq == 0 {
		t.Fatalf("publish durable: err=%v seq=%d", err, seq)
	}

	attempt1, err := worker.NextMessage(2 * time.Second)
	if err != nil || attempt1 == nil || attempt1.MsgUUID != jobID {
		t.Fatalf("attempt1 failed: err=%v msg=%+v", err, attempt1)
	}
	// Delayed NACK (+80ms)
	if err := worker.Nack(attempt1, 80*time.Millisecond); err != nil {
		t.Fatal(err)
	}

	attempt2, err := worker.NextMessage(2 * time.Second)
	if err != nil || attempt2 == nil || attempt2.MsgUUID != jobID {
		t.Fatalf("attempt2 failed: err=%v msg=%+v", err, attempt2)
	}
	// 2nd NACK exceeds max-retries=1 -> DLQ!
	if err := worker.Nack(attempt2, 0); err != nil {
		t.Fatal(err)
	}

	dead, err := dlq.NextMessage(2 * time.Second)
	if err != nil || dead == nil || dead.MsgUUID != jobID || string(dead.Payload) != "order-77" {
		t.Fatalf("DLQ failed: err=%v msg=%+v", err, dead)
	}
}

func TestGoSDK_AuthTokenAndTopology(t *testing.T) {
	addr, stop := startZrod(t, "--auth-token", "super-secret-go")
	defer stop()

	cli, err := Connect(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	// Unauthenticated call must fail with 401
	_, err = cli.Subscribe("secure.>", 64)
	var bErr *BrokerError
	if !errors.As(err, &bErr) || bErr.Code != 401 {
		t.Fatalf("expected 401 BrokerError, got %v", err)
	}

	// Authenticate -> succeeds
	tid, err := cli.Authenticate("super-secret-go")
	if err != nil || tid != 1 {
		t.Fatalf("auth failed: tid=%d err=%v", tid, err)
	}

	topo, err := cli.ClusterTopology()
	if err != nil || len(topo.Nodes) != 1 {
		t.Fatalf("topology failed: err=%v topo=%+v", err, topo)
	}
}

func TestGoSDK_ClusterQuorum3Node(t *testing.T) {
	addrs, stop := startZrodCluster3(t, false)
	defer stop()

	cc, err := ConnectCluster(addrs)
	if err != nil {
		t.Fatalf("ConnectCluster: %v", err)
	}
	defer cc.Close()

	// Publish across multiple subjects to hit different Raft partition leaders via 1-hop smart routing.
	opts := OneToOneOpts()
	opts.CRC = true
	for i := 0; i < 32; i++ {
		subj := fmt.Sprintf("fix.cluster.order.%d", i)
		id, seq, err := cc.PublishQuorum(subj, []byte("raft-payload"), opts)
		if err != nil {
			t.Fatalf("PublishQuorum(%s): %v", subj, err)
		}
		if !id.IsValidV7() || seq == 0 {
			t.Fatalf("bad ack: id=%s seq=%d", id, seq)
		}
	}
}

func percentile(sorted []time.Duration, q float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(float64(len(sorted)-1) * q)
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

// TestGoSDK_TradeCommandResultBenchmark measures apples-to-apples Go-client -> zrod -> Go-worker -> Result
// matching the `api-worker-fix-v2` Trade Command benchmark table.
func TestGoSDK_TradeCommandResultBenchmark(t *testing.T) {
	runMode := func(label string, durable bool, walSync bool, concurrency int, totalOps int) {
		var extra []string
		if durable {
			extra = append(extra, "--data-dir", t.TempDir())
			if !walSync {
				extra = append(extra, "--no-wal-sync")
			}
		}
		addr, stop := startZrodWith(t, 1, true, extra...)
		defer stop()

		perPair := totalOps / concurrency
		warmup := min(200, max(30, perPair/10))
		iters := warmup + perPair

		var ready sync.WaitGroup
		ready.Add(concurrency * 2)
		var workersWG sync.WaitGroup
		var apisWG sync.WaitGroup

		type pairRes struct {
			elapsed time.Duration
			pubLats []time.Duration
			e2eLats []time.Duration
		}
		results := make([]pairRes, concurrency)

		for idx := 0; idx < concurrency; idx++ {
			cmdSubj := fmt.Sprintf("fix.trade.cmd.order.%d", idx)
			resSubj := fmt.Sprintf("fix.trade.result.%d", idx)

			workersWG.Add(1)
			go func() {
				defer workersWG.Done()
				sub, err := Connect(addr)
				if err != nil {
					t.Errorf("worker sub: %v", err)
					return
				}
				defer sub.Close()
				pub, err := Connect(addr)
				if err != nil {
					t.Errorf("worker pub: %v", err)
					return
				}
				defer pub.Close()
				if _, err := sub.Subscribe(cmdSubj, 65536); err != nil {
					t.Errorf("worker subscribe: %v", err)
					return
				}
				resSID, err := pub.RegisterSubject(resSubj)
				if err != nil {
					t.Errorf("worker reg: %v", err)
					return
				}
				resPayload := bytes.Repeat([]byte{0x33}, 120)
				resOpts := OneToOneOpts()
				resOpts.CRC = durable
				ready.Done()
				ready.Wait()

				for i := 0; i < iters; i++ {
					msg, err := sub.NextMessage(10 * time.Second)
					if err != nil || msg == nil {
						t.Errorf("worker recv: err=%v", err)
						return
					}
					if durable {
						if _, _, err := pub.PublishDurableByID(resSID, resPayload, resOpts); err != nil {
							t.Errorf("worker pub durable: %v", err)
							return
						}
						_ = sub.Ack(msg)
					} else {
						if _, err := pub.PublishByID(resSID, resPayload, resOpts); err != nil {
							t.Errorf("worker pub: %v", err)
							return
						}
					}
				}
			}()

			apisWG.Add(1)
			go func(slot int) {
				defer apisWG.Done()
				pub, err := Connect(addr)
				if err != nil {
					t.Errorf("api pub: %v", err)
					return
				}
				defer pub.Close()
				sub, err := Connect(addr)
				if err != nil {
					t.Errorf("api sub: %v", err)
					return
				}
				defer sub.Close()
				if _, err := sub.Subscribe(resSubj, 65536); err != nil {
					t.Errorf("api subscribe: %v", err)
					return
				}
				cmdSID, err := pub.RegisterSubject(cmdSubj)
				if err != nil {
					t.Errorf("api reg: %v", err)
					return
				}
				cmdPayload := bytes.Repeat([]byte{0x11}, 160)
				cmdOpts := OneToOneOpts()
				cmdOpts.CRC = durable
				ready.Done()
				ready.Wait()

				for i := 0; i < warmup; i++ {
					if durable {
						_, _, _ = pub.PublishDurableByID(cmdSID, cmdPayload, cmdOpts)
					} else {
						_, _ = pub.PublishByID(cmdSID, cmdPayload, cmdOpts)
					}
					m, _ := sub.NextMessage(10 * time.Second)
					if durable && m != nil {
						_ = sub.Ack(m)
					}
				}

				pubLats := make([]time.Duration, 0, perPair)
				e2eLats := make([]time.Duration, 0, perPair)
				tStart := time.Now()
				for i := 0; i < perPair; i++ {
					t0 := time.Now()
					if durable {
						if _, _, err := pub.PublishDurableByID(cmdSID, cmdPayload, cmdOpts); err != nil {
							t.Errorf("api pub durable: %v", err)
							return
						}
						pubLats = append(pubLats, time.Since(t0))
					} else {
						if _, err := pub.PublishByID(cmdSID, cmdPayload, cmdOpts); err != nil {
							t.Errorf("api pub: %v", err)
							return
						}
					}
					res, err := sub.NextMessage(10 * time.Second)
					if err != nil || res == nil {
						t.Errorf("api recv: err=%v", err)
						return
					}
					e2eLats = append(e2eLats, time.Since(t0))
					if durable {
						_ = sub.Ack(res)
					}
				}
				results[slot] = pairRes{elapsed: time.Since(tStart), pubLats: pubLats, e2eLats: e2eLats}
			}(idx)
		}

		apisWG.Wait()
		workersWG.Wait()

		var allPub, allE2E []time.Duration
		var maxElapsed time.Duration
		for _, r := range results {
			if r.elapsed > maxElapsed {
				maxElapsed = r.elapsed
			}
			allPub = append(allPub, r.pubLats...)
			allE2E = append(allE2E, r.e2eLats...)
		}
		slices.Sort(allPub)
		slices.Sort(allE2E)

		pubStr := "–"
		if durable && len(allPub) > 0 {
			pubStr = fmt.Sprintf("%.3f ms", float64(percentile(allPub, 0.50).Nanoseconds())/1e6)
		}
		p50us := float64(percentile(allE2E, 0.50).Nanoseconds()) / 1e3
		p99us := float64(percentile(allE2E, 0.99).Nanoseconds()) / 1e3
		tput := float64(len(allE2E)) / maxElapsed.Seconds()

		t.Logf("%-44s | pub p50: %-9s | cmd->res p50/p99: %7.1f us / %7.1f us | tput: %8.0f/s (n=%d)",
			label, pubStr, p50us, p99us, tput, len(allE2E))
	}

	runQuorumMode := func(label string, walSync bool, totalOps int) {
		addrs, stop := startZrodCluster3(t, walSync)
		defer stop()

		cmdSubj := "fix.trade.cmd.order.0"
		resSubj := "fix.trade.result.0"

		seed, err := Connect(addrs[0])
		if err != nil {
			t.Fatal(err)
		}
		topo, err := seed.ClusterTopology()
		_ = seed.Close()
		if err != nil {
			t.Fatal(err)
		}
		leaderAddr := func(subj string) string {
			p := PartitionForSubject(subj, topo.NumPartitions)
			if _, addr, ok := topo.LeaderFor(p); ok {
				return addr
			}
			return addrs[0]
		}
		cmdLeader := leaderAddr(cmdSubj)
		resLeader := leaderAddr(resSubj)

		warmup := 50
		iters := warmup + totalOps
		var ready sync.WaitGroup
		ready.Add(2)
		var wwg sync.WaitGroup
		wwg.Add(1)
		go func() {
			defer wwg.Done()
			sub, err := Connect(cmdLeader)
			if err != nil {
				t.Errorf("q worker sub: %v", err)
				return
			}
			defer sub.Close()
			pub, err := Connect(resLeader)
			if err != nil {
				t.Errorf("q worker pub: %v", err)
				return
			}
			defer pub.Close()
			if _, err := sub.Subscribe(cmdSubj, 65536); err != nil {
				t.Errorf("q worker subscribe: %v", err)
				return
			}
			resSID, err := pub.RegisterSubject(resSubj)
			if err != nil {
				t.Errorf("q worker reg: %v", err)
				return
			}
			resPayload := bytes.Repeat([]byte{0x33}, 120)
			resOpts := OneToOneOpts()
			resOpts.CRC = true
			ready.Done()
			ready.Wait()
			for i := 0; i < iters; i++ {
				msg, err := sub.NextMessage(10 * time.Second)
				if err != nil || msg == nil {
					t.Errorf("q worker recv: %v", err)
					return
				}
				if _, _, err := pub.PublishQuorumByID(resSID, resPayload, resOpts); err != nil {
					t.Errorf("q worker pub: %v", err)
					return
				}
				_ = sub.Ack(msg)
			}
		}()

		pub, err := Connect(cmdLeader)
		if err != nil {
			t.Fatal(err)
		}
		defer pub.Close()
		sub, err := Connect(resLeader)
		if err != nil {
			t.Fatal(err)
		}
		defer sub.Close()
		if _, err := sub.Subscribe(resSubj, 65536); err != nil {
			t.Fatal(err)
		}
		cmdSID, err := pub.RegisterSubject(cmdSubj)
		if err != nil {
			t.Fatal(err)
		}
		cmdPayload := bytes.Repeat([]byte{0x11}, 160)
		cmdOpts := OneToOneOpts()
		cmdOpts.CRC = true
		ready.Done()
		ready.Wait()

		for i := 0; i < warmup; i++ {
			_, _, _ = pub.PublishQuorumByID(cmdSID, cmdPayload, cmdOpts)
			m, _ := sub.NextMessage(10 * time.Second)
			if m != nil {
				_ = sub.Ack(m)
			}
		}

		pubLats := make([]time.Duration, 0, totalOps)
		e2eLats := make([]time.Duration, 0, totalOps)
		tStart := time.Now()
		for i := 0; i < totalOps; i++ {
			t0 := time.Now()
			if _, _, err := pub.PublishQuorumByID(cmdSID, cmdPayload, cmdOpts); err != nil {
				t.Fatalf("q api pub: %v", err)
			}
			pubLats = append(pubLats, time.Since(t0))
			res, err := sub.NextMessage(10 * time.Second)
			if err != nil || res == nil {
				t.Fatalf("q api recv: %v", err)
			}
			e2eLats = append(e2eLats, time.Since(t0))
			_ = sub.Ack(res)
		}
		elapsed := time.Since(tStart)
		wwg.Wait()

		slices.Sort(pubLats)
		slices.Sort(e2eLats)
		pubStr := fmt.Sprintf("%.3f ms", float64(percentile(pubLats, 0.50).Nanoseconds())/1e6)
		p50us := float64(percentile(e2eLats, 0.50).Nanoseconds()) / 1e3
		p99us := float64(percentile(e2eLats, 0.99).Nanoseconds()) / 1e3
		tput := float64(len(e2eLats)) / elapsed.Seconds()
		t.Logf("%-44s | pub p50: %-9s | cmd->res p50/p99: %7.1f us / %7.1f us | tput: %8.0f/s (n=%d)",
			label, pubStr, p50us, p99us, tput, len(e2eLats))
	}

	runMode("Go->zro Tier 0 Ephemeral (1-in-flight)", false, false, 1, 5000)
	runMode("Go->zro Tier 0 Ephemeral (8 parallel)", false, false, 8, 16000)
	runMode("Go->zro Tier 1 WAL default (1-in-flight)", true, false, 1, 2000)
	runMode("Go->zro Tier 1 WAL default (8 parallel)", true, false, 8, 8000)
	runMode("Go->zro Tier 1 WAL sync:always (1-in-flight)", true, true, 1, 800)
	runMode("Go->zro Tier 1 WAL sync:always (8 parallel)", true, true, 8, 3200)
	runQuorumMode("Go->zro Tier 2 3-Node Quorum RF=3 (default)", false, 1000)
	runQuorumMode("Go->zro Tier 2 3-Node Quorum RF=3 (sync)", true, 300)
}

func TestOriginClusterExtHeaderRoundtrip(t *testing.T) {
	var extBuf [originClusterExtLen]byte
	n := encodeOriginClusterExt(42, extBuf[:])
	if n != originClusterExtLen {
		t.Fatalf("expected %d ext bytes, got %d", originClusterExtLen, n)
	}
	id := NewUUIDv7()
	hdr := FrameHeader{
		Opcode:       OpPub,
		Flags:        MakeFlags(TierLocalWAL, 0, true),
		SubjectID:    7,
		MsgUUID:      id,
		MaxConsumers: uint32(CategoryOneToOne),
	}
	wire := make([]byte, HeaderLen+MaxFrameBodyLen)
	wLen, err := encodeFrameWithExt(hdr, extBuf[:], []byte("geo-payload"), wire)
	if err != nil {
		t.Fatalf("encodeFrameWithExt: %v", err)
	}
	decHdr, extRaw, payload, consumed, err := decodeFrameWithExt(wire[:wLen])
	if err != nil {
		t.Fatalf("decodeFrameWithExt: %v", err)
	}
	if consumed != wLen {
		t.Fatalf("consumed=%d want %d", consumed, wLen)
	}
	if !decHdr.Flags.HasExt() {
		t.Fatalf("expected HAS_EXT flag set")
	}
	if string(payload) != "geo-payload" {
		t.Fatalf("payload=%q want geo-payload", string(payload))
	}
	cid, found, err := parseOriginClusterFromExt(extRaw)
	if err != nil || !found || cid != 42 {
		t.Fatalf("parseOriginClusterFromExt=(%d, %v, %v), want (42, true, nil)", cid, found, err)
	}
}
