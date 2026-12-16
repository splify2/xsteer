package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/splify2/xsteer/node"
)

func main() {
	dir := os.Getenv("XNODE_DATA")
	if dir == "" {
		dir = "/data"
	}
	cfg, e := node.LoadConfig(dir)
	if e != nil {
		log.Fatal("Проверьте конфигурацию ноды")
	}
	n, e := node.Open(cfg, os.Getenv("XNODE_JOIN"), os.Getenv("XNODE_PIN"))
	if e != nil {
		log.Fatal("Нода не запущена. Проверьте XNODE_IP, рабочие домены XNODE_SNI, том, приглашение и состояние сети")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if n.Run(ctx) != nil {
		log.Fatal("Не удалось запустить службы. Проверьте порты, сертификаты и права")
	}
}
