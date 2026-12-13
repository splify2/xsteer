package conf

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/splify2/xsteer/internal/qos"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/xlink"
)

// Пределы. Совпадают с движком на C (XS_PEERS_MAX и прочие) — конфигурация носится между
// роутером и десктопом, и файл, принятый одной реализацией и отвергнутый другой, означал бы,
// что «настроено» зависит от того, куда его положили.
const (
	// PeersMax — пиров в звезде на один хаб. Тридцать два, а не тысяча: это домашние роутеры и
	// десктопы, а поиск пира по статическому ключу линейный (зовётся раз на рукопожатие).
	// Переполнение — ОТКАЗ, а не отбрасывание лишних: пир, молча не попавший в таблицу, это
	// пир, который «настроен и не работает».
	PeersMax = 32
	// AllowedMax — префиксов на пира. Домашнему хватает двух-трёх (его сеть и адрес внутри
	// туннеля), но полный туннель С ИСКЛЮЧЕНИЯМИ — обычное дело: «весь трафик, кроме локальных
	// и корпоративных сетей» раскладывается калькулятором AllowedIPs в два-три десятка
	// префиксов (0.0.0.0/0 минус 10/8, 172/8, 100/8 — уже девятнадцать). Шестнадцати на это не
	// хватало, и конфиг самого частого сценария отвергался. Шестьдесят четыре покрывают любой
	// разумный список исключений; таблица маршрутов — просто срез, платить за запас нечем.
	AllowedMax = 64
	// ConfMax — предел файла. Больший отвергается, а не читается частично.
	ConfMax = (128 << 10) - 5
	// LinkMax повторяет предел канала из пакета wire; продублирован здесь, чтобы разбор не
	// зависел от него импортом: conf обязан собираться сам по себе, его читают утилиты.
	LinkMax = 1500
)

// Role — роли: хаб слушает, пир соединяется. Роль в файле не написана — её задаёт сторона,
// которая файл читает, — но разбор ОДИН, иначе получились бы два представления об одной
// сущности, и требования проверяются здесь, по роли.
type Role int

const (
	RoleSpoke Role = iota // пир: десктоп или роутер
	RoleHub               // хаб на сервере
)

// Allowed — префикс в ХОСТОВОМ порядке: маски удобнее строить и сравнивать так, а на пути
// данных это стоит одного разворота байт на пакет против шестидесяти четырёх сравнений.
// Порядок назван здесь, чтобы вопрос не возникал.
type Allowed struct {
	Net, Mask uint32
	Plen      int
}

// Peer — пир из конфигурации.
type Peer struct {
	Pub [32]byte
	// Для именного профиля Endpoint и порт извлекаются из каталога CA.
	Name         string
	Endpoint     string
	EndpointPort int // 0 — Endpoint не задан (так у хаба: пир позвонит сам)
	Allowed      []Allowed
	Keepalive    int // секунды; 0 — выключено
	// KeepaliveSet: «нет ключа» и «PersistentKeepalive = 0» — РАЗНЫЕ вещи. Первое означает
	// «поставь умолчание», второе — «выключи». Без этого признака выключить keepalive было
	// нечем: ноль молча превращался бы в умолчание, и человек, написавший 0, получал бы ровно
	// то, от чего отказывался.
	KeepaliveSet bool
}

// Conf — всё, что можно печатать. Секретов здесь нет ни одного.
type Conf struct {
	Traffic        []qos.Rule
	DSCP           byte
	GetCertificate func(*tls.ClientHelloInfo) (*tls.Certificate, error) `json:"-"`
	TokenLabel     string
	SignedNodes    []byte
	LosslessPort   int
	ResolverPort   int
	ServiceDir     string
	Transport      string
	TLSMode        string // пусто и required требуют TLS; legacy — только явная совместимость
	RevokedFile    string
	TLSName        string // имя хаба в сертификате внешнего TLS; не SNI внутреннего Hello
	TLSCA          []byte // корень X.509 в переносимом профиле ноды
	TLSCAFile      string // отдельные корни X.509 клиента (PEM)
	TLSCertFile    string // цепочка X.509 хаба (PEM)
	TLSKeyFile     string // путь к ключу TLS хаба
	BrutalBPS      uint64
	ReceiveKbps    uint32
	History        ReceiveHistory
	LinkKbps       uint32
	Trust          provider.Trust
	Provider       bool
	Addr           uint32 // адрес внутри туннеля, хостовый порядок
	AddrPlen       int
	MTU            int // 0 — вывести из MTU канала
	ListenPort     int // 0 — не слушать (пир)
	SNI            string
	// DNS — серверы имён, которые встают на устройство туннеля. Пусто — не трогать резолвер.
	//
	// Нужны полному туннелю: без них запросы уходят серверу физического интерфейса (обычно это
	// адрес роутера), и провайдер видит, куда человек ходит, хотя сам трафик спрятан. Применяет
	// их платформа — на Windows через winipcfg, на Linux отказ назван прямо, потому что там
	// именами распоряжается dnsmasq.
	DNS   []string
	Peers []Peer
}

// Secrets — то, что печатать нельзя никогда.
type Secrets struct {
	Priv    [32]byte
	HasPriv bool
}

// Wipe затирает приватный ключ.
//
// Разным соединениям не нужна общая переменная для затирания.
func (s *Secrets) Wipe() { clear(s.Priv[:]); s.HasPriv = false; runtime.KeepAlive(s) }

// Ключи wg, поведение которых мы не реализуем. Отвергаются НАЗЫВАЯ замену: человек,
// скопировавший конфигурацию из wg-quick, обязан узнать, что его PostUp не выполнится, —
// иначе он будет ждать от туннеля того, чего тот не делает.
var refused = []struct{ key, why string }{
	{"Table", "таблицами маршрутизации распоряжается сам клиент"},
	{"FwMark", "метку клиент выбирает сам, задать её снаружи нельзя"},
	{"PreUp", "клиент не исполняет команды из конфигурации"},
	{"PostUp", "клиент не исполняет команды из конфигурации"},
	{"PreDown", "клиент не исполняет команды из конфигурации"},
	{"PostDown", "клиент не исполняет команды из конфигурации"},
	{"SaveConfig", "клиент конфигурацию не перезаписывает"},
	{"PresharedKey", "xsteer не использует предварительный ключ: принять его молча значило бы " +
		"сказать «настроено», не настроив ничего"},
}

// Известные ключи — для подсказки при опечатке: опечатка в имени ключа не должна требовать
// чтения документации.
var known = []string{
	"PrivateKey", "Address", "MTU", "ListenPort", "SNI", "DNS",
	"Transport", "TLSMode", "TLSName", "TLSCA", "TLSCAFile", "LinkKbps", "ReceiveKbps", "BrutalBPS", "TLSCertFile", "TLSKeyFile", "RevokedFile",
	"PublicKey", "AllowedIPs", "Endpoint", "PersistentKeepalive",
}

func lev(a, b string) int {
	la, lb := len(a), len(b)
	if la > 32 || lb > 32 {
		return 99
	}
	prev := make([]int, lb+1)
	cur := make([]int, lb+1)
	for j := 0; j <= lb; j++ {
		prev[j] = j
	}
	for i := 1; i <= la; i++ {
		cur[0] = i
		for j := 1; j <= lb; j++ {
			c := 1
			if a[i-1]|32 == b[j-1]|32 {
				c = 0
			}
			m := prev[j] + 1
			if cur[j-1]+1 < m {
				m = cur[j-1] + 1
			}
			if prev[j-1]+c < m {
				m = prev[j-1] + c
			}
			cur[j] = m
		}
		copy(prev, cur)
	}
	return prev[lb]
}

func didYouMean(key string) string {
	best, bd := "", 99
	for _, k := range known {
		if d := lev(key, k); d < bd {
			bd, best = d, k
		}
	}
	if bd <= 3 {
		return best
	}
	return ""
}

func ieq(a, b string) bool { return strings.EqualFold(a, b) }

// parsePfx разбирает «10.0.0.0/24» или «1.2.3.4» (то же, что /32).
func parsePfx(s string) (Allowed, bool) {
	var a Allowed
	host, plen := s, 32
	if i := strings.IndexByte(s, '/'); i >= 0 {
		host = s[:i]
		v, err := strconv.Atoi(s[i+1:])
		if err != nil || v < 0 || v > 32 {
			return a, false
		}
		plen = v
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return a, false
	}
	v4 := ip.To4()
	// ParseIP принимает и IPv6, и «1.2.3.4» в виде ::ffff:1.2.3.4; нам нужен именно IPv4, и
	// проверка идёт по To4, а не по наличию двоеточия: адрес ::ffff:10.0.0.1 двоеточие имеет,
	// а маршрутизацией является ровно IPv4.
	if v4 == nil || strings.ContainsRune(host, ':') {
		return a, false
	}
	net32 := uint32(v4[0])<<24 | uint32(v4[1])<<16 | uint32(v4[2])<<8 | uint32(v4[3])
	var mask uint32
	if plen > 0 {
		mask = ^uint32(0) << (32 - plen)
	}
	// Хост-биты за маской обнуляются молча, как это делает и wg: «10.0.0.5/24» человек пишет
	// чаще, чем «10.0.0.0/24», и отвергать это значило бы придираться.
	a.Net, a.Mask, a.Plen = net32&mask, mask, plen
	return a, true
}

// Parse разбирает текст конфигурации. Чистая функция: ни файлов, ни времени, ни завершения
// процесса — поэтому её и проверяет тест литералами. Это единственное место, куда в клиент
// попадает текст, написанный человеком руками.
func Parse(text []byte, role Role) (*Conf, *Secrets, error) {
	if bytes.IndexByte(text, 0) >= 0 {
		return nil, nil, fmt.Errorf("нулевой байт в конфигурации")
	}
	c := &Conf{}
	s := &Secrets{}
	if len(text) > ConfMax {
		return nil, nil, fmt.Errorf("файл больше %d КиБ", ConfMax/1024)
	}

	const (
		sectNone  = -1 // секции ещё не было
		sectIface = -2
	)
	inPeer := sectNone
	haveAddr := false

	// Разделяем по любому концу строки: файл приносят из Windows, из буфера обмена и
	// перетаскиванием, и все три дают разное — CRLF, LF и одинокий CR. Пустые строки при этом
	// СОХРАНЯЮТСЯ, а не схлопываются: номер строки в тексте отказа — половина его пользы, и
	// «строка 7» обязана указывать на седьмую строку файла, а не на седьмую непустую.
	norm := strings.ReplaceAll(strings.ReplaceAll(string(text), "\r\n", "\n"), "\r", "\n")
	raw := strings.Split(norm, "\n")

	for i, rawLine := range raw {
		lineNo := i + 1
		if label, ok := strings.CutPrefix(rawLine, "# XToken "); ok && len(label) <= 64 {
			c.TokenLabel = label
		}
		for _, prefix := range []string{"# XNodes64 ", "# XNodesHex "} {
			if v, ok := strings.CutPrefix(rawLine, prefix); ok {
				if len(c.SignedNodes) != 0 {
					return nil, nil, provider.ErrCert
				}
				var err error
				if prefix == "# XNodes64 " {
					c.SignedNodes, err = base64.StdEncoding.Strict().DecodeString(v)
				} else {
					c.SignedNodes, err = hex.DecodeString(v)
				}
				if err != nil || len(c.SignedNodes) == 0 || len(c.SignedNodes) > xlink.DirectoryMax {
					return nil, nil, provider.ErrCert
				}
			}
		}
		line := strings.Trim(rawLine, " \t")
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		// Комментарий в конце строки: «#» после пробела или табуляции и всё за ним. Так пишет
		// сам пример в steer/docs/xsteer.md («MTU = 1439  # необязательно…») и так читает
		// wg-quick. Разбор на C (xsconf.c) снимает его точно так же — две реализации одного
		// формата обязаны принимать один и тот же файл. «#» вплотную к значению («1400#x»)
		// комментарием не считается: это хвост значения, и строгий разбор числа его отвергнет.
		for j := 1; j < len(line); j++ {
			if line[j] == '#' && (line[j-1] == ' ' || line[j-1] == '\t') {
				line = strings.TrimRight(line[:j], " \t")
				break
			}
		}

		if line[0] == '[' {
			br := strings.IndexByte(line, ']')
			if br < 0 {
				return nil, nil, fmt.Errorf("строка %d: секция без закрывающей скобки", lineNo)
			}
			name := strings.Trim(line[1:br], " \t")
			switch {
			case ieq(name, "Interface"):
				inPeer = sectIface
			case ieq(name, "Peer"):
				if len(c.Peers) >= PeersMax {
					return nil, nil, fmt.Errorf("строка %d: пиров больше %d", lineNo, PeersMax)
				}
				c.Peers = append(c.Peers, Peer{})
				inPeer = len(c.Peers) - 1
			default:
				// Неизвестная секция — отказ, а не «все её ключи неизвестны»: иначе один
				// опечатанный заголовок породил бы десяток жалоб на ключи, и настоящая причина
				// утонула бы в них.
				return nil, nil, fmt.Errorf("строка %d: неизвестная секция [%s] "+
					"(нужна [Interface] или [Peer])", lineNo, name)
			}
			continue
		}

		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			return nil, nil, fmt.Errorf("строка %d: нет знака равенства", lineNo)
		}
		key := strings.Trim(line[:eq], " \t")
		val := strings.Trim(line[eq+1:], " \t")
		if key == "" {
			return nil, nil, fmt.Errorf("строка %d: пустое имя ключа", lineNo)
		}
		if val == "" {
			return nil, nil, fmt.Errorf("строка %d: у ключа %s нет значения", lineNo, key)
		}
		if inPeer == sectNone {
			return nil, nil, fmt.Errorf("строка %d: ключ %s вне секции", lineNo, key)
		}
		for _, r := range refused {
			if ieq(key, r.key) {
				return nil, nil, fmt.Errorf("строка %d: ключ %s не поддерживается — %s",
					lineNo, r.key, r.why)
			}
		}

		if inPeer == sectIface {
			switch {
			case ieq(key, "TrafficClass"):
				r, ok := qos.ParseRule(val)
				if !ok || len(c.Traffic) >= 64 {
					return nil, nil, fmt.Errorf("TrafficClass требует udp/порт/xlossless, tcp/порт/bulk или normal")
				}
				c.Traffic = append(c.Traffic, r)
			case ieq(key, "LosslessPort"):
				port, e := strconv.ParseUint(val, 10, 16)
				if role != RoleHub || e != nil || port == 0 || c.LosslessPort != 0 {
					return nil, nil, fmt.Errorf("LosslessPort требует порт местной службы хаба")
				}
				c.LosslessPort = int(port)
			case ieq(key, "ResolverPort"):
				port, e := strconv.ParseUint(val, 10, 16)
				if role != RoleHub || e != nil || port == 0 || c.ResolverPort != 0 {
					return nil, nil, fmt.Errorf("ResolverPort требует порт местного резолвера хаба")
				}
				c.ResolverPort = int(port)
			case ieq(key, "ServiceDir"):
				if role != RoleHub || c.ServiceDir != "" {
					return nil, nil, fmt.Errorf("ServiceDir допускается один раз у хаба")
				}
				c.ServiceDir = val
			case ieq(key, "Transport"):
				if c.Transport != "" || val != "tcp" && val != "auto" && val != "quic" {
					return nil, nil, fmt.Errorf("Transport требует tcp, quic или auto")
				}
				c.Transport = val
			case ieq(key, "TLSMode"):
				if c.TLSMode != "" || val != "legacy" && val != "required" {
					return nil, nil, fmt.Errorf("TLSMode требует required или legacy один раз")
				}
				c.TLSMode = val
			case ieq(key, "RevokedFile"):
				if c.RevokedFile != "" {
					return nil, nil, fmt.Errorf("RevokedFile допускается один раз")
				}
				c.RevokedFile = val
			case ieq(key, "TLSName"):
				if role != RoleSpoke || c.TLSName != "" || len(val) > 253 || strings.ContainsAny(val, " \t/*") {
					return nil, nil, fmt.Errorf("строка %d: TLSName требует одно имя хаба у клиента", lineNo)
				}
				c.TLSName = val
			case ieq(key, "TLSCA"):
				der, err := base64.StdEncoding.Strict().DecodeString(val)
				if err != nil || len(der) == 0 || role != RoleSpoke || len(c.TLSCA) != 0 {
					return nil, nil, fmt.Errorf("TLSCA требует один сертификат DER в base64 у клиента")
				}
				c.TLSCA = der
			case ieq(key, "TLSCAFile"):
				if role != RoleSpoke || c.TLSCAFile != "" {
					return nil, nil, fmt.Errorf("TLSCAFile допускается один раз у клиента")
				}
				c.TLSCAFile = val
			case ieq(key, "TLSCertFile"):
				if role != RoleHub || c.TLSCertFile != "" {
					return nil, nil, fmt.Errorf("TLSCertFile допускается один раз у хаба")
				}
				c.TLSCertFile = val
			case ieq(key, "TLSKeyFile"):
				if role != RoleHub || c.TLSKeyFile != "" {
					return nil, nil, fmt.Errorf("TLSKeyFile допускается один раз у хаба")
				}
				c.TLSKeyFile = val
			case ieq(key, "ReceiveKbps"):
				rate, e := strconv.ParseUint(val, 10, 32)
				if e != nil || rate > 10_000_000 || role != RoleSpoke {
					return nil, nil, fmt.Errorf("ReceiveKbps требует 0 (авто) или до 10000000 кбит/с в профиле клиента")
				}
				c.ReceiveKbps = uint32(rate)
			case ieq(key, "LinkKbps"):
				rate, e := strconv.ParseUint(val, 10, 32)
				if e != nil || rate == 0 || c.LinkKbps != 0 {
					return nil, nil, fmt.Errorf("LinkKbps требует положительную скорость в кбит/с")
				}
				c.LinkKbps = uint32(rate)
			case ieq(key, "BrutalBPS"):
				rate, e := strconv.ParseUint(val, 10, 32)
				if e != nil || rate < 1024 {
					return nil, nil, fmt.Errorf("BrutalBPS требует не менее 1024 байт/с")
				}
				c.BrutalBPS = rate
			case ieq(key, "ProviderRoot"):
				k, e := KeyDecode(val)
				if e != nil || c.Provider || k == [32]byte{} {
					return nil, nil, provider.ErrCert
				}
				c.Trust.Root = k
				c.Provider = true
			case ieq(key, "Certificate"):
				b, e := hex.DecodeString(val)
				if _, err := provider.ParseChain(b); e != nil || len(c.Trust.Chain) != 0 || err != nil {
					return nil, nil, provider.ErrCert
				}
				c.Trust.Chain = b
			case ieq(key, "Revoked"):
				k, e := KeyDecode(val)
				if e != nil || len(c.Trust.Revoked) >= 64 {
					return nil, nil, provider.ErrCert
				}
				c.Trust.Revoked = append(c.Trust.Revoked, k)
			case ieq(key, "PrivateKey"):
				k, err := KeyDecode(val)
				if err != nil {
					return nil, nil, fmt.Errorf("строка %d: PrivateKey должен быть 32 байта в "+
						"base64 (%d символа, как у wg genkey)", lineNo, KeyB64)
				}
				s.Priv, s.HasPriv = k, true
			case ieq(key, "Address"):
				// IPv6 отвергается ЯВНО. Маршрутизация клиента только про IPv4, и принять адрес
				// значило бы обещать то, чего нет: туннель поднялся бы, а трафик не пошёл.
				if strings.ContainsRune(val, ':') {
					return nil, nil, fmt.Errorf("строка %d: Address только IPv4 — "+
						"маршрутизация клиента про IPv4", lineNo)
				}
				a, ok := parsePfx(val)
				if !ok {
					return nil, nil, fmt.Errorf("строка %d: Address должен быть вида 10.0.0.2/24", lineNo)
				}
				host := val
				if i := strings.IndexByte(val, '/'); i >= 0 {
					host = val[:i]
				}
				ip := net.ParseIP(host).To4()
				if ip == nil {
					return nil, nil, fmt.Errorf("строка %d: Address не разобран", lineNo)
				}
				// Адрес берётся БЕЗ обнуления хост-битов: это адрес устройства, а не сеть.
				c.Addr = uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
				c.AddrPlen = a.Plen
				haveAddr = true
			case ieq(key, "MTU"):
				v, err := strconv.Atoi(val)
				if err != nil || v < 576 || v > LinkMax {
					return nil, nil, fmt.Errorf("строка %d: MTU вне разумного (576..%d)", lineNo, LinkMax)
				}
				c.MTU = v
			case ieq(key, "ListenPort"):
				v, err := strconv.Atoi(val)
				if err != nil || v < 1 || v > 65535 {
					return nil, nil, fmt.Errorf("строка %d: ListenPort вне 1..65535", lineNo)
				}
				c.ListenPort = v
			case ieq(key, "SNI"):
				if len(val) > 127 {
					return nil, nil, fmt.Errorf("строка %d: SNI длиннее 127 символов", lineNo)
				}
				c.SNI = val
			case ieq(key, "DNS"):
				// Только литералы адресов: имя сервера имён пришлось бы разрешать через сервер
				// имён, которого ещё нет. Разбираем здесь, а не при применении, потому что
				// опечатка в адресе обязана остановить запуск, а не всплыть предупреждением
				// уже под поднятым туннелем.
				for _, part := range strings.Split(val, ",") {
					part = strings.TrimSpace(part)
					if part == "" {
						continue
					}
					if _, err := netip.ParseAddr(part); err != nil {
						return nil, nil, fmt.Errorf("строка %d: DNS %q — нужен адрес, а не имя",
							lineNo, part)
					}
					c.DNS = append(c.DNS, part)
				}
			default:
				if h := didYouMean(key); h != "" {
					return nil, nil, fmt.Errorf("строка %d: неизвестный ключ %s — возможно, %s", lineNo, key, h)
				}
				return nil, nil, fmt.Errorf("строка %d: неизвестный ключ %s", lineNo, key)
			}
			continue
		}

		pe := &c.Peers[inPeer]
		switch {
		case ieq(key, "PublicKey"):
			k, err := KeyDecode(val)
			if err != nil {
				return nil, nil, fmt.Errorf("строка %d: PublicKey должен быть 32 байта в base64", lineNo)
			}
			pe.Pub = k
		case ieq(key, "AllowedIPs"):
			for _, item := range strings.Split(val, ",") {
				item = strings.Trim(item, " \t")
				if item == "" {
					continue
				}
				if len(pe.Allowed) >= AllowedMax {
					return nil, nil, fmt.Errorf("строка %d: префиксов у пира больше %d", lineNo, AllowedMax)
				}
				a, ok := parsePfx(item)
				if !ok {
					return nil, nil, fmt.Errorf("строка %d: AllowedIPs: не разобран префикс %s", lineNo, item)
				}
				pe.Allowed = append(pe.Allowed, a)
			}
		case ieq(key, "Endpoint"):
			if pe.Name != "" || pe.Endpoint != "" {
				return nil, nil, provider.ErrCert
			}
			if _, _, ok := provider.SplitName(val); ok {
				pe.Name = val
				continue
			}
			colon := strings.LastIndexByte(val, ':')
			if colon < 0 {
				return nil, nil, fmt.Errorf("строка %d: Endpoint должен быть вида адрес:порт", lineNo)
			}
			port, err := strconv.Atoi(val[colon+1:])
			if err != nil || port < 1 || port > 65535 {
				return nil, nil, fmt.Errorf("строка %d: Endpoint: порт вне 1..65535", lineNo)
			}
			host := val[:colon]
			if ip := net.ParseIP(host); ip == nil || ip.To4() == nil {
				return nil, nil, fmt.Errorf("строка %d: Endpoint задаётся адресом, а не именем: "+
					"разрешение имени пошло бы через DNS, который сам может идти в этот туннель", lineNo)
			}
			pe.Endpoint, pe.EndpointPort = host, port
		case ieq(key, "PersistentKeepalive"):
			v, err := strconv.Atoi(val)
			if err != nil || v < 0 || v > 3600 {
				return nil, nil, fmt.Errorf("строка %d: PersistentKeepalive вне 0..3600", lineNo)
			}
			pe.Keepalive, pe.KeepaliveSet = v, true
		default:
			if h := didYouMean(key); h != "" {
				return nil, nil, fmt.Errorf("строка %d: неизвестный ключ %s — возможно, %s", lineNo, key, h)
			}
			return nil, nil, fmt.Errorf("строка %d: неизвестный ключ %s", lineNo, key)
		}
	}

	// ---- проверки целого файла ----
	if len(c.SignedNodes) > 0 || len(c.Peers) > 0 && c.Peers[0].Name != "" {
		if !c.Provider || role == RoleHub || len(c.Peers) != 1 {
			return nil, nil, provider.ErrCert
		}
		pe := &c.Peers[0]
		d, e := xlink.Verify(c.SignedNodes, c.Trust, uint64(time.Now().Unix()))
		if e != nil {
			return nil, nil, e
		}
		n, ok := d.Find(pe.Pub)
		if !ok || n.Name != pe.Name {
			return nil, nil, provider.ErrCert
		}
		if pe.Name != "" {
			pe.Endpoint, pe.EndpointPort = n.Addr.Addr().String(), int(n.Addr.Port())
			if len(d.SNI) > 0 {
				if c.TLSName != "@node" || len(c.TLSCA) == 0 || sha256.Sum256(c.TLSCA) != d.CAHash {
					return nil, nil, provider.ErrCert
				}
				names := d.WorkingNames(c.Trust.Root)
				if !slices.Contains(names, c.SNI) {
					if !slices.Contains(d.SNI, c.SNI) {
						return nil, nil, provider.ErrCert
					}
					c.SNI = names[0]
				}
				if !xlink.ValidSNI(names) {
					return nil, nil, provider.ErrCert
				}
				c.TLSName = c.SNI
			} else if c.TLSName == "@node" {
				c.TLSName = pe.Endpoint
			}
			c.Trust.Names = d.Names()
		} else if pe.Endpoint != n.Addr.Addr().String() || pe.EndpointPort != int(n.Addr.Port()) {
			return nil, nil, provider.ErrCert
		}
	}

	if err := c.ValidateTLS(role); err != nil {
		return nil, nil, err
	}
	if !c.Provider && (c.LosslessPort != 0 || c.ResolverPort != 0 || c.ServiceDir != "" || c.Transport != "" || c.ReceiveKbps != 0 || c.BrutalBPS != 0 || c.LinkKbps != 0 || len(c.Trust.Chain) > 0 || len(c.Trust.Revoked) > 0) || c.Provider && role == RoleHub && len(c.Trust.Chain) == 0 {
		return nil, nil, provider.ErrCert
	}
	if !s.HasPriv {
		return nil, nil, fmt.Errorf("нет PrivateKey в [Interface]")
	}
	if !haveAddr {
		return nil, nil, fmt.Errorf("нет Address в [Interface]")
	}
	if len(c.Peers) == 0 {
		return nil, nil, fmt.Errorf("нет ни одной секции [Peer]")
	}
	for i := range c.Peers {
		pe := &c.Peers[i]
		if pe.Pub == ([32]byte{}) {
			return nil, nil, fmt.Errorf("пир %d: нет PublicKey", i+1)
		}
		if len(pe.Allowed) == 0 {
			return nil, nil, fmt.Errorf("пир %d: нет AllowedIPs", i+1)
		}
		// Один и тот же публичный ключ у двух пиров — это либо копипаста, либо попытка завести
		// двух пиров с одним ключом. И то и другое означает, что трафик достанется
		// непредсказуемому из них: хаб ищет пира по ключу.
		for k := 0; k < i; k++ {
			if pe.Pub == c.Peers[k].Pub {
				return nil, nil, fmt.Errorf("пиры %d и %d: один и тот же PublicKey", k+1, i+1)
			}
		}
	}

	if role == RoleSpoke {
		if c.ListenPort != 0 {
			return nil, nil, fmt.Errorf("ListenPort — это конфигурация хаба: пир никуда не слушает")
		}
		// Две секции [Peer] у пира означали бы, что часть трафика идёт мимо хаба, а маршрут
		// пир↔пир через хаб — обещание топологии, а не деталь реализации.
		if len(c.Peers) != 1 {
			return nil, nil, fmt.Errorf("у пира ровно одна секция [Peer] — хаб; сети других " +
				"пиров задаются их префиксами в AllowedIPs этого пира")
		}
		if c.Peers[0].EndpointPort == 0 {
			return nil, nil, fmt.Errorf("единственному пиру нужен Endpoint: соединение начинает пир, а не хаб")
		}
		// Умолчание wg — 25 секунд, и оно же здесь: пир за NAT обязан поддерживать отображение
		// живым, потому что дозвониться до него хаб не может. Подставляется только когда ключа
		// НЕ БЫЛО: явный ноль означает «выключено».
		if !c.Peers[0].KeepaliveSet {
			c.Peers[0].Keepalive = 25
		}
	} else {
		if c.ListenPort == 0 {
			return nil, nil, fmt.Errorf("хабу нужен ListenPort")
		}
		for i := range c.Peers {
			if c.Peers[i].EndpointPort != 0 {
				return nil, nil, fmt.Errorf("пир %d: Endpoint в конфигурации хаба бессмыслен — "+
					"пиры живут за NAT и приходят сами", i+1)
			}
		}
		// Пересечение префиксов двух пиров ОТВЕРГАЕТСЯ, а не разрешается «последний победил»,
		// как это делает wg. На хабе неоднозначность означает молчаливый увод трафика к другому
		// пиру, и найти такое по симптому нельзя: работает, но не туда.
		for i := range c.Peers {
			for k := 0; k < i; k++ {
				for _, x := range c.Peers[i].Allowed {
					for _, y := range c.Peers[k].Allowed {
						m := x.Mask & y.Mask
						if x.Net&m == y.Net&m {
							return nil, nil, fmt.Errorf("пиры %d и %d: AllowedIPs пересекаются — "+
								"хаб не смог бы решить, кому отдать пакет", k+1, i+1)
						}
					}
				}
			}
		}
	}
	return c, s, nil
}
