package xsteer

import (
	"context"
	"strings"

	"github.com/splify2/xsteer/bootstrap"
)

// Bootstrap выполняет сетевой импорт в фоновом потоке приложения.
// Сохраните ConfText также при ожидании одобрения заявки.
func (t *Tunnel) Bootstrap(link, pin string) error {
	profile, err := bootstrap.Import(context.Background(), strings.TrimSpace(link), pin, nil)
	if len(profile) > 0 {
		if e := t.Configure(string(profile)); e != nil {
			return e
		}
	}
	return err
}
