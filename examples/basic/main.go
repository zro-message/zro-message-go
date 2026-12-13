package main

import (
	"fmt"
	"log"
	"os"
	"time"

	zro "github.com/zro-message/zro-message-go"
)

func main() {
	addr := os.Getenv("ZRO_ADDR")
	if addr == "" {
		addr = "127.0.0.1:7222"
	}

	client, err := zro.ConnectWithOptions(addr, zro.ClientOptions{
		ConnectTimeout: 3 * time.Second,
		ControlTimeout: 3 * time.Second,
		AutoReconnect:  true,
	})
	if err != nil {
		log.Fatalf("connect %s: %v", addr, err)
	}
	defer client.Close()

	rtt, err := client.Ping()
	if err != nil {
		log.Fatalf("ping: %v", err)
	}
	fmt.Printf("Connected to zrod (%s), RTT=%v\n", addr, rtt)

	if _, err := client.Subscribe("orders.*", 1024); err != nil {
		log.Fatalf("subscribe: %v", err)
	}

	// 1. Durable 1-to-1 publish with hardware CRC32C
	opts := zro.OneToOneOpts()
	opts.CRC = true
	id, seq, err := client.PublishDurable("orders.created", []byte(`{"order_id":1001,"qty":2}`), opts)
	if err != nil {
		log.Fatalf("publish durable: %v", err)
	}
	fmt.Printf("Published durable uuid=%s wal_seq=%d\n", id, seq)

	msg, err := client.NextMessage(3 * time.Second)
	if err != nil || msg == nil {
		log.Fatalf("next message: %v", err)
	}
	fmt.Printf("Delivered uuid=%s payload=%s\n", msg.MsgUUID, string(msg.Payload))
	if err := client.Ack(msg); err != nil {
		log.Fatalf("ack: %v", err)
	}

	// 2. Scheduled delivery + pre-delivery Update + Cancel by UUIDv7
	schedOpts := zro.OneToOneOpts()
	schedOpts.Delay = 10 * time.Second
	schedID, _, err := client.PublishDurable("orders.scheduled", []byte("initial-payload"), schedOpts)
	if err != nil {
		log.Fatalf("publish scheduled: %v", err)
	}
	fmt.Printf("Scheduled uuid=%s (+10s)\n", schedID)

	upd, err := client.Update("orders.scheduled", schedID, zro.UpdateOptions{
		Payload:           []byte("updated-payload"),
		SetPayload:        true,
		IfUndeliveredOnly: true,
	})
	if err != nil {
		log.Fatalf("update: %v", err)
	}
	fmt.Printf("Updated uuid=%s status=%d\n", schedID, upd.Status)

	cancelAck, err := client.Cancel("orders.scheduled", schedID)
	if err != nil {
		log.Fatalf("cancel: %v", err)
	}
	fmt.Printf("Cancelled uuid=%s status=%d\n", schedID, cancelAck.Status)
}
