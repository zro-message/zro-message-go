# zro-message-go

Official production-grade, **zero-dependency** native Go SDK for [**zromessage**](https://github.com/zro-message/zro-message) (`ZROv1` binary wire protocol).

[![Go Version](https://img.shields.io/badge/go-1.24%2B-00ADD8?style=flat-square&logo=go)](https://go.dev/)
[![Dependencies](https://img.shields.io/badge/dependencies-0%20(stdlib%20only)-brightgreen?style=flat-square)](#)
[![License](https://img.shields.io/badge/license-Apache--2.0-lightgrey?style=flat-square)](LICENSE)

---

## Key Features

- **Zero External Dependencies**: Pure Go standard library — zero reflection, minimal allocations, hardware-accelerated CRC32C (`hash/crc32` Castagnoli).
- **Client-Side RFC 9562 `UUIDv7`**: Mandatory monotonic `UUIDv7` generated client-side (`NewUUIDv7()`) for end-to-end idempotency across retries and failovers.
- **Unified 3-Tier Delivery**:
  - **Tier 0 (`Publish`)**: Ultra-low-latency ephemeral pub/sub.
  - **Tier 1 (`PublishDurable`)**: Local `O_DIRECT` WAL durable delivery with `PUB_ACK`.
  - **Tier 2 (`PublishQuorum`)**: Sharded Multi-Raft `RF=3` majority quorum delivery.
- **First-Class Delivery Controls**: `Broadcast` (`0`), `OneToOne` (`1`), `MaxConsumers(N)`, scheduled delivery (`Delay` / `DeliverAtMs`), pre-delivery `Update` by `UUIDv7`, and in-flight `Cancel` by `UUIDv7`.
- **High-Throughput Batching & Auto-Chunking**: `PublishBatch` (`PUB_BATCH`) and transparent payload chunking/reassembly from `64 KiB` up to `16 MiB` with bounded memory & TTL eviction.
- **Smart 1-Hop `ClusterClient`**: Thread-safe, partition-aware Multi-Raft routing with Jump Consistent Hash, automatic `NotLeader` redirect handling, topology refresh, and transparent failover.
- **Production Hardened**: Connect/write/control deadlines, TCP keepalive, optional auto-reconnect with subscription restore, TLS 1.3 (`*tls.Config`), bearer token auth, automatic credit window replenishment, and `ExtHeader::OriginClusterId` support for multi-region geo-replication.

---

## Installation

```bash
go get github.com/zro-message/zro-message-go
```

---

## Quick Start

### Basic Publish, Subscribe, Durable ACK, Schedule, Update & Cancel

```go
package main

import (
	"fmt"
	"log"
	"time"

	zro "github.com/zro-message/zro-message-go"
)

func main() {
	client, err := zro.Connect("127.0.0.1:7222")
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	// Subscribe to a wildcard subject with a 1024-message credit window
	if _, err := client.Subscribe("orders.*", 1024); err != nil {
		log.Fatal(err)
	}

	// Publish a durable 1-to-1 message (returns client-generated UUIDv7 & WAL seq)
	opts := zro.OneToOneOpts()
	opts.CRC = true
	msgID, walSeq, err := client.PublishDurable("orders.created", []byte(`{"id":1001}`), opts)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Published durable uuid=%s wal_seq=%d\n", msgID, walSeq)

	// Receive and ACK
	msg, err := client.NextMessage(3 * time.Second)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Received uuid=%s payload=%s\n", msg.MsgUUID, string(msg.Payload))
	if err := client.Ack(msg); err != nil {
		log.Fatal(err)
	}

	// Schedule a delayed message, mutate it before delivery, then cancel it by UUIDv7
	schedOpts := zro.OneToOneOpts()
	schedOpts.Delay = 10 * time.Second
	schedID, _, err := client.PublishDurable("orders.reminder", []byte("v1"), schedOpts)
	if err != nil {
		log.Fatal(err)
	}

	_, err = client.Update("orders.reminder", schedID, zro.UpdateOptions{
		Payload:    []byte("v2-updated"),
		SetPayload: true,
	})
	if err != nil {
		log.Fatal(err)
	}

	cancelRes, err := client.Cancel("orders.reminder", schedID)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Cancel status=%d\n", cancelRes.Status)
}
```

### Smart 1-Hop Multi-Raft `ClusterClient`

```go
cluster, err := zro.ConnectClusterWithOptions(
	[]string{"127.0.0.1:7221", "127.0.0.1:7222", "127.0.0.1:7223"},
	zro.ClusterOptions{
		AuthToken: "your-secret-token",
		ClientOptions: zro.ClientOptions{
			ConnectTimeout: 3 * time.Second,
			ControlTimeout: 5 * time.Second,
			AutoReconnect:  true,
		},
	},
)
if err != nil {
	log.Fatal(err)
}
defer cluster.Close()

// Routes in 1 hop directly to the partition leader and handles failover automatically
uuid, commitIdx, err := cluster.PublishQuorum("orders.btcusd", []byte("buy 1.5"), zro.OneToOneOpts())
```

### TLS 1.3 & Authentication

```go
tlsCfg := &tls.Config{
	MinVersion: tls.VersionTLS13,
	ServerName: "broker.example.com",
}
client, err := zro.ConnectWithOptions("broker.example.com:7443", zro.ClientOptions{
	TLSConfig:     tlsCfg,
	AuthToken:     "your-bearer-token",
	AutoReconnect: true,
})
```

---

## Examples

- [examples/basic/main.go](examples/basic/main.go) — Ephemeral & durable pub/sub, `ACK`, scheduled delivery, `Update`, and `Cancel` by `UUIDv7`.
- [examples/cluster/main.go](examples/cluster/main.go) — Smart 1-hop `ClusterClient` against a 3-node Multi-Raft `zrod` cluster.

---

## Testing

```bash
go vet ./...
go test -race -count=1 -v ./...
```

---

## License

[Apache-2.0](LICENSE)
