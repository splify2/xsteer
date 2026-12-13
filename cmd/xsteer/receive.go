package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/splify2/xsteer/conf"
)

// Только публичный идентификатор хаба, дата и скорость. При недоступном
// кэше первая загрузка по-прежнему измеряет скорость во время передачи.
func receiveHistory(c *conf.Conf) func(uint32) {
	dir, e := os.UserCacheDir()
	if e != nil || c.ReceiveKbps != 0 || !c.Provider || len(c.Peers) != 1 {
		return nil
	}
	dir = filepath.Join(dir, "xsteer")
	name := filepath.Join(dir, fmt.Sprintf("receive-%x.json", c.Peers[0].Pub))
	if b, e := os.ReadFile(name); e == nil {
		_ = json.Unmarshal(b, &c.History)
	}
	return func(kbps uint32) {
		h := c.History.Record(time.Now(), kbps)
		if os.MkdirAll(dir, 0700) != nil {
			return
		}
		f, err := os.CreateTemp(dir, ".rate-*")
		if err != nil {
			return
		}
		defer os.Remove(f.Name())
		err = json.NewEncoder(f).Encode(h)
		if f.Close() == nil && err == nil {
			_ = os.Rename(f.Name(), name)
		}
	}
}
