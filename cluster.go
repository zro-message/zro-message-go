package zro

import (
	"crypto/tls"
	"errors"
	"strings"
	"sync"
	"time"
)

// ClusterOptions configures authentication, TLS, and per-node ClientOptions for ClusterClient.
type ClusterOptions struct {
	AuthToken     string
	TLSConfig     *tls.Config
	ClientOptions ClientOptions
}

func (o ClusterOptions) toClientOptions() ClientOptions {
	co := o.ClientOptions
	if o.AuthToken != "" {
		co.AuthToken = o.AuthToken
	}
	if o.TLSConfig != nil {
		co.TLSConfig = o.TLSConfig
	}
	return co.withDefaults()
}

// isNonRetryableError returns true for permanent / client / auth / quota errors that must fail fast
// without tearing down healthy connections or amplifying load with 25x retries.
func isNonRetryableError(err error) bool {
	if err == nil {
		return false
	}
	var be *BrokerError
	if errors.As(err, &be) {
		switch be.Code {
		case 400, 401, 403, 404, 413, 422, 429:
			return true
		}
	}
	if errors.Is(err, ErrBodyTooLarge) ||
		errors.Is(err, ErrPayloadTooLarge) ||
		errors.Is(err, ErrInvalidUUIDv7) ||
		errors.Is(err, ErrInvalidUpdate) ||
		errors.Is(err, ErrInvalidDelay) {
		return true
	}
	return false
}

type clusterSub struct {
	pattern    string
	window     uint32
	nodeSubIDs map[string]uint32
}

// ClusterClient is a thread-safe, partition-aware Smart Go Client providing 1-hop direct-to-leader
// routing, TLS + Auth support, multi-node topology refresh, and transparent idempotent failover.
type ClusterClient struct {
	mu        sync.Mutex
	clientOpt ClientOptions
	seeds     []string
	topology  *TopologySnapshot
	conns     map[string]*Client // keyed by client_addr (not stale node_id)
	subConns  map[string]*Client // dedicated subscriber connections keyed by client_addr
	subs      map[uint32]*clusterSub
	nextSubID uint32
	pollIdx   int
}

// ConnectCluster connects to any reachable seed node and downloads the live Multi-Raft topology.
func ConnectCluster(seeds []string) (*ClusterClient, error) {
	return ConnectClusterWithOptions(seeds, ClusterOptions{})
}

// ConnectClusterWithOptions connects with TLS, AuthToken, and ClientOptions to any reachable seed node.
func ConnectClusterWithOptions(seeds []string, opts ClusterOptions) (*ClusterClient, error) {
	if len(seeds) == 0 {
		return nil, errors.New("zro: no seed nodes provided")
	}
	co := opts.toClientOptions()
	var lastErr error = errors.New("zro: no seed nodes reachable")
	for _, seed := range seeds {
		cli, err := ConnectWithOptions(seed, co)
		if err != nil {
			lastErr = err
			if isNonRetryableError(err) {
				return nil, err
			}
			continue
		}
		topo, err := cli.ClusterTopology()
		if err != nil {
			_ = cli.Close()
			lastErr = err
			if isNonRetryableError(err) {
				return nil, err
			}
			continue
		}
		cc := &ClusterClient{
			clientOpt: co,
			seeds:     append([]string(nil), seeds...),
			topology:  topo,
			conns:     map[string]*Client{seed: cli},
			subConns:  make(map[string]*Client),
			subs:      make(map[uint32]*clusterSub),
			nextSubID: 1,
		}
		// If topology advertises self_addr differently, keep key aligned with topology's ClientAddr.
		for _, n := range topo.Nodes {
			if n.NodeID == topo.SelfNodeID && n.ClientAddr != "" && n.ClientAddr != seed {
				delete(cc.conns, seed)
				cc.conns[n.ClientAddr] = cli
			}
		}
		cc.mergeSeedsFromTopologyLocked(topo)
		return cc, nil
	}
	return nil, lastErr
}

func (cc *ClusterClient) mergeSeedsFromTopologyLocked(topo *TopologySnapshot) {
	if topo == nil {
		return
	}
	for _, n := range topo.Nodes {
		cc.addSeedLocked(n.ClientAddr)
	}
}

func (cc *ClusterClient) addSeedLocked(addr string) {
	if addr == "" {
		return
	}
	for _, s := range cc.seeds {
		if s == addr {
			return
		}
	}
	cc.seeds = append(cc.seeds, addr)
}

// Topology returns a snapshot of the cached cluster placement map.
func (cc *ClusterClient) Topology() *TopologySnapshot {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	return cc.topology
}

// Close closes all cached node and subscriber connections.
func (cc *ClusterClient) Close() error {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	for addr, c := range cc.conns {
		_ = c.Close()
		delete(cc.conns, addr)
	}
	for addr, c := range cc.subConns {
		_ = c.Close()
		delete(cc.subConns, addr)
	}
	clear(cc.subs)
	return nil
}

// RefreshTopology fetches the latest leader map across cluster nodes and picks the freshest snapshot.
func (cc *ClusterClient) RefreshTopology() (*TopologySnapshot, error) {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	return cc.refreshTopologyLocked("", "")
}

func (cc *ClusterClient) refreshTopologyLocked(avoidAddr, preferAddr string) (*TopologySnapshot, error) {
	var best *TopologySnapshot
	var bestTerm uint64

	consider := func(topo *TopologySnapshot) {
		if topo == nil {
			return
		}
		term := topo.maxPartitionTerm()
		if best == nil || term > bestTerm || (term == bestTerm && len(topo.Nodes) > len(best.Nodes)) {
			best = topo
			bestTerm = term
		}
	}

	// 1. Try preferred hint address first (e.g. from NotLeaderError.LeaderAddr).
	if preferAddr != "" {
		cc.addSeedLocked(preferAddr)
		if cli, err := cc.connForAddrLocked(preferAddr); err == nil {
			if topo, terr := cli.ClusterTopology(); terr == nil {
				consider(topo)
				cc.mergeSeedsFromTopologyLocked(topo)
				cc.topology = best
				return best, nil
			} else if isNonRetryableError(terr) {
				return nil, terr
			} else {
				cc.dropConnLocked(preferAddr)
			}
		} else if isNonRetryableError(err) {
			return nil, err
		}
	}

	// 2. Query surviving open connections (skipping avoidAddr on first pass).
	probed := make(map[string]bool)
	openAddrs := make([]string, 0, len(cc.conns))
	for addr := range cc.conns {
		if addr != avoidAddr {
			openAddrs = append(openAddrs, addr)
		}
	}
	for _, addr := range openAddrs {
		probed[addr] = true
		cli := cc.conns[addr]
		topo, err := cli.ClusterTopology()
		if err == nil {
			consider(topo)
			continue
		}
		if isNonRetryableError(err) {
			return nil, err
		}
		cc.dropConnLocked(addr)
	}

	// 3. Probe remaining seeds (discovering fresher leaders across nodes).
	seedsCopy := append([]string(nil), cc.seeds...)
	for _, addr := range seedsCopy {
		if probed[addr] || addr == avoidAddr {
			continue
		}
		probed[addr] = true
		cli, err := cc.connForAddrLocked(addr)
		if err != nil {
			if isNonRetryableError(err) {
				return nil, err
			}
			continue
		}
		topo, err := cli.ClusterTopology()
		if err != nil {
			if isNonRetryableError(err) {
				return nil, err
			}
			cc.dropConnLocked(addr)
			continue
		}
		consider(topo)
	}

	// 4. Fallback to avoidAddr only if no other node answered.
	if best == nil && avoidAddr != "" {
		if cli, err := cc.connForAddrLocked(avoidAddr); err == nil {
			if topo, terr := cli.ClusterTopology(); terr == nil {
				consider(topo)
			} else if isNonRetryableError(terr) {
				return nil, terr
			} else {
				cc.dropConnLocked(avoidAddr)
			}
		} else if isNonRetryableError(err) {
			return nil, err
		}
	}

	if best == nil {
		return nil, errors.New("zro: unable to refresh cluster topology from any node")
	}
	cc.mergeSeedsFromTopologyLocked(best)
	cc.topology = best
	return best, nil
}

// Publish routes a Tier 0 / policy-default publish 1-hop to the Partition Leader.
func (cc *ClusterClient) Publish(subject string, payload []byte, opts PublishOptions) (UUIDv7, error) {
	if opts.Delay < 0 {
		return NilUUID, ErrInvalidDelay
	}
	if len(payload) > MaxChunkedPayloadLen {
		return NilUUID, ErrPayloadTooLarge
	}
	if opts.MsgUUID == NilUUID {
		opts.MsgUUID = NewUUIDv7()
	}

	cc.mu.Lock()
	defer cc.mu.Unlock()

	var lastErr error = errors.New("zro: cluster publish failed")
	var hintAddr string
	for attempt := 0; attempt < 25; attempt++ {
		targetAddr, ok := cc.targetAddrLocked(subject, hintAddr)
		hintAddr = ""
		if !ok {
			time.Sleep(40 * time.Millisecond)
			if _, rerr := cc.refreshTopologyLocked("", ""); isNonRetryableError(rerr) {
				return NilUUID, rerr
			}
			continue
		}
		cli, err := cc.connForAddrLocked(targetAddr)
		if err != nil {
			if isNonRetryableError(err) {
				return NilUUID, err
			}
			lastErr = err
			time.Sleep(40 * time.Millisecond)
			_, _ = cc.refreshTopologyLocked(targetAddr, "")
			continue
		}
		id, err := cli.Publish(subject, payload, opts)
		if err == nil {
			return id, nil
		}
		if isNonRetryableError(err) {
			return NilUUID, err
		}
		lastErr = err
		var nl *NotLeaderError
		if errors.As(err, &nl) {
			hintAddr = nl.LeaderAddr
			if hintAddr != "" {
				cc.addSeedLocked(hintAddr)
			} else {
				time.Sleep(30 * time.Millisecond)
			}
			_, _ = cc.refreshTopologyLocked(targetAddr, hintAddr)
			continue
		}
		cc.dropConnLocked(targetAddr)
		time.Sleep(40 * time.Millisecond)
		_, _ = cc.refreshTopologyLocked(targetAddr, "")
	}
	return NilUUID, lastErr
}

// PublishDurable routes a Tier 1 Local WAL publish 1-hop to the Partition Leader with automatic failover.
func (cc *ClusterClient) PublishDurable(subject string, payload []byte, opts PublishOptions) (UUIDv7, uint32, error) {
	opts.Tier = TierLocalWAL
	return cc.publishAcked(subject, payload, opts, false)
}

// PublishQuorum routes directly 1-hop to the Partition Leader (RF=3) with automatic failover
// and guaranteed idempotent retry using the exact same client-generated UUIDv7.
func (cc *ClusterClient) PublishQuorum(subject string, payload []byte, opts PublishOptions) (UUIDv7, uint32, error) {
	opts.Tier = TierQuorum
	return cc.publishAcked(subject, payload, opts, true)
}

func (cc *ClusterClient) publishAcked(subject string, payload []byte, opts PublishOptions, quorum bool) (UUIDv7, uint32, error) {
	if opts.Delay < 0 {
		return NilUUID, 0, ErrInvalidDelay
	}
	if len(payload) > MaxChunkedPayloadLen {
		return NilUUID, 0, ErrPayloadTooLarge
	}
	if opts.MsgUUID == NilUUID {
		opts.MsgUUID = NewUUIDv7()
	}

	cc.mu.Lock()
	defer cc.mu.Unlock()

	var lastErr error = errors.New("zro: quorum publish failed")
	var hintAddr string
	for attempt := 0; attempt < 25; attempt++ {
		targetAddr, ok := cc.targetAddrLocked(subject, hintAddr)
		hintAddr = ""
		if !ok {
			time.Sleep(40 * time.Millisecond)
			if _, rerr := cc.refreshTopologyLocked("", ""); isNonRetryableError(rerr) {
				return NilUUID, 0, rerr
			}
			continue
		}
		cli, err := cc.connForAddrLocked(targetAddr)
		if err != nil {
			if isNonRetryableError(err) {
				return NilUUID, 0, err
			}
			lastErr = err
			time.Sleep(40 * time.Millisecond)
			_, _ = cc.refreshTopologyLocked(targetAddr, "")
			continue
		}
		var id UUIDv7
		var idx uint32
		if quorum {
			id, idx, err = cli.PublishQuorum(subject, payload, opts)
		} else {
			id, idx, err = cli.PublishDurable(subject, payload, opts)
		}
		if err == nil {
			return id, idx, nil
		}
		if isNonRetryableError(err) {
			return NilUUID, 0, err
		}
		lastErr = err
		var nl *NotLeaderError
		if errors.As(err, &nl) {
			hintAddr = nl.LeaderAddr
			if hintAddr != "" {
				cc.addSeedLocked(hintAddr)
			} else {
				time.Sleep(30 * time.Millisecond)
			}
			_, _ = cc.refreshTopologyLocked(targetAddr, hintAddr)
			continue
		}
		cc.dropConnLocked(targetAddr)
		time.Sleep(40 * time.Millisecond)
		_, _ = cc.refreshTopologyLocked(targetAddr, "")
	}
	return NilUUID, 0, lastErr
}

// Cancel sends OpCancel 1-hop to the Partition Leader with automatic failover.
func (cc *ClusterClient) Cancel(subject string, id UUIDv7) (CancelAckInfo, error) {
	if !id.IsValidV7() {
		return CancelAckInfo{}, ErrInvalidUUIDv7
	}

	cc.mu.Lock()
	defer cc.mu.Unlock()

	var lastErr error = errors.New("zro: cluster cancel failed")
	var hintAddr string
	for attempt := 0; attempt < 25; attempt++ {
		targetAddr, ok := cc.targetAddrLocked(subject, hintAddr)
		hintAddr = ""
		if !ok {
			time.Sleep(40 * time.Millisecond)
			if _, rerr := cc.refreshTopologyLocked("", ""); isNonRetryableError(rerr) {
				return CancelAckInfo{}, rerr
			}
			continue
		}
		cli, err := cc.connForAddrLocked(targetAddr)
		if err != nil {
			if isNonRetryableError(err) {
				return CancelAckInfo{}, err
			}
			lastErr = err
			time.Sleep(40 * time.Millisecond)
			_, _ = cc.refreshTopologyLocked(targetAddr, "")
			continue
		}
		ack, err := cli.Cancel(subject, id)
		if err == nil {
			return ack, nil
		}
		if isNonRetryableError(err) {
			return CancelAckInfo{}, err
		}
		lastErr = err
		var nl *NotLeaderError
		if errors.As(err, &nl) {
			hintAddr = nl.LeaderAddr
			if hintAddr != "" {
				cc.addSeedLocked(hintAddr)
			} else {
				time.Sleep(30 * time.Millisecond)
			}
			_, _ = cc.refreshTopologyLocked(targetAddr, hintAddr)
			continue
		}
		cc.dropConnLocked(targetAddr)
		time.Sleep(30 * time.Millisecond)
		_, _ = cc.refreshTopologyLocked(targetAddr, "")
	}
	return CancelAckInfo{}, lastErr
}

// Update sends OpUpdate 1-hop to the Partition Leader with automatic failover.
func (cc *ClusterClient) Update(subject string, id UUIDv7, opts UpdateOptions) (UpdateAckInfo, error) {
	if !id.IsValidV7() {
		return UpdateAckInfo{}, ErrInvalidUUIDv7
	}
	if opts.Delay != nil && *opts.Delay < 0 {
		return UpdateAckInfo{}, ErrInvalidDelay
	}

	cc.mu.Lock()
	defer cc.mu.Unlock()

	var lastErr error = errors.New("zro: cluster update failed")
	var hintAddr string
	for attempt := 0; attempt < 25; attempt++ {
		targetAddr, ok := cc.targetAddrLocked(subject, hintAddr)
		hintAddr = ""
		if !ok {
			time.Sleep(40 * time.Millisecond)
			if _, rerr := cc.refreshTopologyLocked("", ""); isNonRetryableError(rerr) {
				return UpdateAckInfo{}, rerr
			}
			continue
		}
		cli, err := cc.connForAddrLocked(targetAddr)
		if err != nil {
			if isNonRetryableError(err) {
				return UpdateAckInfo{}, err
			}
			lastErr = err
			time.Sleep(40 * time.Millisecond)
			_, _ = cc.refreshTopologyLocked(targetAddr, "")
			continue
		}
		ack, err := cli.Update(subject, id, opts)
		if err == nil {
			return ack, nil
		}
		if isNonRetryableError(err) {
			return UpdateAckInfo{}, err
		}
		lastErr = err
		var nl *NotLeaderError
		if errors.As(err, &nl) {
			hintAddr = nl.LeaderAddr
			if hintAddr != "" {
				cc.addSeedLocked(hintAddr)
			} else {
				time.Sleep(30 * time.Millisecond)
			}
			_, _ = cc.refreshTopologyLocked(targetAddr, hintAddr)
			continue
		}
		cc.dropConnLocked(targetAddr)
		time.Sleep(30 * time.Millisecond)
		_, _ = cc.refreshTopologyLocked(targetAddr, "")
	}
	return UpdateAckInfo{}, lastErr
}

// Subscribe creates a cluster-aware subscription. Concrete subjects route to their partition leader;
// wildcard patterns (`*` or `>`) subscribe across all known cluster nodes.
func (cc *ClusterClient) Subscribe(pattern string, creditWindow uint32) (uint32, error) {
	cc.mu.Lock()
	defer cc.mu.Unlock()

	isWildcard := strings.ContainsAny(pattern, "*>")
	var addrs []string
	if !isWildcard {
		if addr, ok := cc.targetAddrLocked(pattern, ""); ok {
			addrs = []string{addr}
		}
	}
	if len(addrs) == 0 {
		for _, n := range cc.topology.Nodes {
			if n.ClientAddr != "" {
				addrs = append(addrs, n.ClientAddr)
			}
		}
		if len(addrs) == 0 {
			addrs = append(addrs, cc.seeds...)
		}
	}

	subID := cc.nextSubID
	cc.nextSubID++
	if cc.nextSubID == 0 {
		cc.nextSubID = 1
	}

	nodeSubIDs := make(map[string]uint32, len(addrs))
	var lastErr error
	for _, addr := range addrs {
		cli, err := cc.subConnForAddrLocked(addr)
		if err != nil {
			if isNonRetryableError(err) {
				return 0, err
			}
			lastErr = err
			continue
		}
		remoteID, err := cli.Subscribe(pattern, creditWindow)
		if err != nil {
			if isNonRetryableError(err) {
				return 0, err
			}
			lastErr = err
			cc.dropSubConnLocked(addr)
			continue
		}
		nodeSubIDs[addr] = remoteID
	}
	if len(nodeSubIDs) == 0 {
		if lastErr != nil {
			return 0, lastErr
		}
		return 0, errors.New("zro: unable to subscribe on any cluster node")
	}

	cc.subs[subID] = &clusterSub{
		pattern:    pattern,
		window:     creditWindow,
		nodeSubIDs: nodeSubIDs,
	}
	return subID, nil
}

// Unsubscribe removes a cluster subscription across all nodes it was registered on.
func (cc *ClusterClient) Unsubscribe(subID uint32) error {
	cc.mu.Lock()
	defer cc.mu.Unlock()

	sub, ok := cc.subs[subID]
	if !ok {
		return nil
	}
	delete(cc.subs, subID)
	var firstErr error
	for addr, remoteID := range sub.nodeSubIDs {
		if cli, exists := cc.subConns[addr]; exists {
			if err := cli.Unsubscribe(remoteID); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// NextMessage polls active cluster subscriber connections up to timeout (0 = block until a message arrives).
func (cc *ClusterClient) NextMessage(timeout time.Duration) (*Message, error) {
	var deadline time.Time
	if timeout > 0 {
		deadline = time.Now().Add(timeout)
	}

	for {
		cc.mu.Lock()
		addrs := make([]string, 0, len(cc.subConns))
		for addr := range cc.subConns {
			addrs = append(addrs, addr)
		}
		if len(addrs) == 0 {
			cc.mu.Unlock()
			return nil, errors.New("zro: no active cluster subscriptions")
		}

		// Single subscriber connection fast path.
		if len(addrs) == 1 {
			addr := addrs[0]
			cli := cc.subConns[addr]
			wait := timeout
			if !deadline.IsZero() {
				wait = time.Until(deadline)
				if wait <= 0 {
					cc.mu.Unlock()
					return nil, nil
				}
			}
			msg, err := cli.NextMessage(wait)
			if err != nil {
				cc.dropSubConnLocked(addr)
				cc.mu.Unlock()
				return nil, err
			}
			cc.mu.Unlock()
			return msg, nil
		}

		// Multiple subscriber connections: round-robin with short poll slice.
		sliceWait := 20 * time.Millisecond
		if !deadline.IsZero() {
			rem := time.Until(deadline)
			if rem <= 0 {
				cc.mu.Unlock()
				return nil, nil
			}
			if rem < sliceWait {
				sliceWait = rem
			}
		}
		idx := cc.pollIdx % len(addrs)
		cc.pollIdx++
		addr := addrs[idx]
		cli := cc.subConns[addr]
		msg, err := cli.NextMessage(sliceWait)
		if err != nil {
			cc.dropSubConnLocked(addr)
			cc.mu.Unlock()
			return nil, err
		}
		cc.mu.Unlock()
		if msg != nil {
			return msg, nil
		}
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			return nil, nil
		}
	}
}

func (cc *ClusterClient) targetAddrLocked(subject, hintAddr string) (string, bool) {
	if hintAddr != "" {
		return hintAddr, true
	}
	if cc.topology == nil {
		return "", false
	}
	pid := PartitionForSubject(subject, cc.topology.NumPartitions)
	_, addr, ok := cc.topology.LeaderFor(pid)
	return addr, ok
}

func (cc *ClusterClient) connForAddrLocked(addr string) (*Client, error) {
	if cli, ok := cc.conns[addr]; ok && !cli.IsBroken() {
		return cli, nil
	}
	if cli, ok := cc.conns[addr]; ok {
		_ = cli.Close()
		delete(cc.conns, addr)
	}
	cli, err := ConnectWithOptions(addr, cc.clientOpt)
	if err != nil {
		return nil, err
	}
	cc.conns[addr] = cli
	return cli, nil
}

func (cc *ClusterClient) dropConnLocked(addr string) {
	if cli, ok := cc.conns[addr]; ok {
		_ = cli.Close()
		delete(cc.conns, addr)
	}
}

func (cc *ClusterClient) subConnForAddrLocked(addr string) (*Client, error) {
	if cli, ok := cc.subConns[addr]; ok && !cli.IsBroken() {
		return cli, nil
	}
	if cli, ok := cc.subConns[addr]; ok {
		_ = cli.Close()
		delete(cc.subConns, addr)
	}
	cli, err := ConnectWithOptions(addr, cc.clientOpt)
	if err != nil {
		return nil, err
	}
	cc.subConns[addr] = cli
	return cli, nil
}

func (cc *ClusterClient) dropSubConnLocked(addr string) {
	if cli, ok := cc.subConns[addr]; ok {
		_ = cli.Close()
		delete(cc.subConns, addr)
	}
}
