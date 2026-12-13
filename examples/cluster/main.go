package main

import (
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	zro "github.com/zro-message/zro-message-go"
)

func main() {
	seedsEnv := os.Getenv("ZRO_SEEDS")
	if seedsEnv == "" {
		seedsEnv = "127.0.0.1:7221,127.0.0.1:7222,127.0.0.1:7223"
	}
	seeds := strings.Split(seedsEnv, ",")

	cluster, err := zro.ConnectClusterWithOptions(seeds, zro.ClusterOptions{
		ClientOptions: zro.ClientOptions{
			ConnectTimeout: 3 * time.Second,
			ControlTimeout: 5 * time.Second,
			AutoReconnect:  true,
		},
	})
	if err != nil {
		log.Fatalf("connect cluster: %v", err)
	}
	defer cluster.Close()

	topo := cluster.Topology()
	fmt.Printf("Cluster topology: %d nodes, %d partitions\n", len(topo.Nodes), topo.NumPartitions)

	id, commitIdx, err := cluster.PublishQuorum("orders.btcusd", []byte(`{"side":"buy","qty":1.5}`), zro.OneToOneOpts())
	if err != nil {
		log.Fatalf("publish quorum: %v", err)
	}
	fmt.Printf("Committed quorum message uuid=%s raft_index=%d\n", id, commitIdx)
}
