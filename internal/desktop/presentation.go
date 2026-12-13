package desktop

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	xbootstrap "github.com/splify2/xsteer/bootstrap"
	"github.com/splify2/xsteer/invite"
)

var ErrNoDNS = errors.New("для подключения Windows нужны права xtun и xdns")
var ErrPIN = errors.New("не удалось открыть приглашение с указанным PIN")
var ErrClock = errors.New("срок действия сертификата устройства ещё не начался")

// Выбор по уже подтверждённым пробам xtun не открывает дополнительных
// сеансов при запуске. До первой проверки доверяем выбору из приглашения.
func (p Profile) ChooseNode(report Report, transport string, now time.Time) int {
	if !p.AutoNode {
		return p.Selected
	}
	best := p.Selected
	var delay float64
	for i, n := range p.Nodes {
		if n.Key == p.PreferredKey && delay == 0 {
			best = i
		}
		if age := now.Sub(report.At); age < 0 || age > 15*time.Minute {
			continue
		}
		for _, r := range report.Results {
			if r.Node == n.Endpoint && r.Service == "xtun" && r.Status == status(nil) && (transport == "auto" || r.Transport == transport) && r.RTTms > 0 && (delay == 0 || r.RTTms < delay) {
				best, delay = i, r.RTTms
			}
		}
	}
	return best
}

// Rates не показывает накопленные байты как скорость. После разрыва
// и сброса счётчиков нужен новый интервал наблюдения.
func Rates(prev, current Status, elapsed time.Duration) (down, up string) {
	if !current.Connected || !prev.Connected || elapsed <= 0 || prev.Endpoint != current.Endpoint || prev.Received > current.Received || prev.Sent > current.Sent {
		return "—", "—"
	}
	rate := func(bytes uint64) string {
		kb := float64(bytes) * 8 / 1000 / elapsed.Seconds()
		if kb < 1000 {
			return fmt.Sprintf("%.0f кбит/с", kb)
		}
		return fmt.Sprintf("%.1f Мбит/с", kb/1000)
	}
	return rate(current.Received - prev.Received), rate(current.Sent - prev.Sent)
}

// FriendlyError не вставляет исходное сообщение (пути, адреса) в уведомления.
func FriendlyError(err error) string {
	if err == nil {
		return ""
	}
	s := strings.ToLower(err.Error())
	has := func(parts ...string) bool {
		for _, part := range parts {
			if strings.Contains(s, part) {
				return true
			}
		}
		return false
	}
	var ne net.Error
	switch {
	case errors.Is(err, ErrNoDNS), has("нужны права xtun и xdns"):
		return "Для этой сети отключён DNS — попросите приглашение с доступом к xdns"
	case errors.Is(err, ErrClock), errors.Is(err, xbootstrap.ErrClock), has("ещё не начался", "current time is before"):
		return "Часы компьютера отстают — синхронизируйте время"
	case errors.Is(err, xbootstrap.ErrToken), has("израсходовано", "уже использовано"):
		return "Приглашение уже использовано или недействительно — попросите новое"
	case errors.Is(err, ErrPIN):
		return "Не удалось открыть приглашение — проверьте PIN"
	case errors.Is(err, invite.ErrLink):
		return "Не удалось открыть приглашение — вставьте ссылку целиком"
	case errors.Is(err, errProfile), has("qr-код", "слишком большой файл"):
		return "Не удалось прочитать приглашение — попросите новую ссылку"
	case errors.Is(err, xbootstrap.ErrCertificate), errors.Is(err, xbootstrap.ErrAccess), has("корень провайдера", "сертификат", "certificate"):
		return "Не удалось подтвердить доступ к сети — обратитесь к администратору"
	case has("служба xsteer", "канал не принадлежит", "wintun"):
		return "Служба VPN недоступна — переустановите xsteer"
	case has("windivert", "прозрачного режима"):
		return "Режим по приложениям недоступен — выберите SOCKS5 в «Дополнительно»"
	case has("wfp", "снятие защиты"):
		return "Не удалось настроить защиту — откройте «Дополнительно» и снимите защиту"
	case errors.Is(err, xbootstrap.ErrUnavailable), errors.As(err, &ne), has("timeout", "нода недоступна", "connection refused", "connectex", "срок ожидания", "нет ответа"):
		return "Нода недоступна из вашей сети — выберите другую ноду"
	case has("отключите туннель"):
		return "VPN работает — сначала отключите его"
	case has("sha-256 объекта"):
		return "Проверьте код файла — в нём должно быть 64 знака"
	case has("16 программ", "16 приложений"):
		return "Выбрано слишком много программ — оставьте до 16"
	case has("подсети ipv4"):
		return "Проверьте список подсетей в разделе «Дополнительно»"
	case has("ключ издателя"):
		return "Обновление недоступно — запросите подписанную сборку"
	case has("запустите проверку"):
		return "Нет результатов — запустите проверку нод"
	case has("для этого устройства"):
		return "Режим недоступен — выберите весь трафик"
	case has("добавьте", ".exe", "путь к exe"):
		return "Отметьте хотя бы одну программу в разделе «Приложения»"
	}
	return "Не удалось выполнить действие — повторите попытку"
}
