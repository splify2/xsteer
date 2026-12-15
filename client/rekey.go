package client

import (
	"context"
	"time"
)

// Разносим начало рукопожатий по слотам. При близком истечении
// сертификата оставляем запас на обмен и повтор. Until не продлеваем.
func rekeyDelay(now time.Time, until uint64, id int) time.Duration {
	delay := 2*time.Minute - time.Duration(id)*time.Second
	if until <= uint64(now.Unix()) {
		return 0
	}
	if until-uint64(now.Unix()) > 150 {
		return delay
	}
	left := time.Unix(int64(until), 0).Sub(now)
	return min(delay, max(left-15*time.Second, 5*time.Second))
}

// Открываем тот же путь с новой парой эфемерных ключей и свежим
// снимком доверия. Действующая сессия продолжает обслуживать TUN до
// обоих Finished. Получателя ready выбирает единственный владелец слота.
func (c *Client) renew(ctx context.Context, id int, current *prepared, ready chan<- *prepared) {
	delay := rekeyDelay(time.Now(), current.channel.Until, id)
	for delay > 0 {
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		if !current.channel.Valid() {
			return
		}
		next, err := c.openPath(ctx, id, current.home, current.path, c.currentCatalog().list)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			c.logf("соединение %d: старый канал остаётся активным, повтор смены ключа через 5 с: %v", id, err)
			delay = 5 * time.Second
			continue
		}
		next.rekey = true
		select {
		case ready <- next:
			// При успешной активации владелец отменит ctx. Если первая
			// запись не прошла, старый канал всё ещё требует замены.
			delay = 5 * time.Second
		case <-ctx.Done():
			next.close()
			return
		}
	}
}
