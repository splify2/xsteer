package main

import (
	"context"
	"errors"
	"log"
	"os"
	"os/signal"
	"path/filepath"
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
	join, pin := os.Getenv("XNODE_JOIN"), os.Getenv("XNODE_PIN")
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "healthcheck":
			if healthcheck(cfg) != nil {
				log.Fatal("Нода не готова")
			}
			return
		case "init", "join":
			if _, err := os.Stat(filepath.Join(dir, "state.json")); !errors.Is(err, os.ErrNotExist) {
				log.Fatal("Том уже используется или закрыт для записи")
			}
			join, pin = "", ""
			if os.Args[1] == "join" {
				join, pin, e = readJoin(os.Stdin)
				if e != nil {
					log.Fatal("Проверьте ссылку новой ноды")
				}
			}
		default:
			log.Fatal("Неизвестная команда xnode")
		}
	}
	n, e := node.Open(cfg, join, pin)
	if e != nil {
		log.Fatal("Нода не запущена. Проверьте XNODE_IP, рабочие домены XNODE_SNI, том, приглашение и состояние сети")
	}
	if len(os.Args) > 1 {
		return
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if n.Run(ctx) != nil {
		log.Fatal("Не удалось запустить службы. Проверьте порты, сертификаты и права")
	}
}
