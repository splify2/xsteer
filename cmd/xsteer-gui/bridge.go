package main

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"path"
	"strings"
	"time"

	"github.com/splify2/xsteer/internal/appvpn"
	"github.com/splify2/xsteer/invite"
)

const origin = "https://xsteer.invalid/"
const pageURL = origin + "index.html"

//go:embed ui
var resources embed.FS

func resource(uri string) ([]byte, string) {
	name, ok := strings.CutPrefix(uri, origin)
	if !ok {
		return nil, ""
	}
	var mime string
	switch path.Ext(name) {
	case ".html":
		mime = "text/html; charset=utf-8"
	case ".css":
		mime = "text/css; charset=utf-8"
	case ".js":
		mime = "text/javascript; charset=utf-8"
	case ".png":
		mime = "image/png"
	case ".woff2":
		mime = "font/woff2"
	default:
		return nil, ""
	}
	b, err := resources.ReadFile("ui/" + name)
	if err != nil {
		return nil, ""
	}
	return b, mime
}

// Отдельная модель для страницы. Profile.Config, Credentials, исходные
// приглашения и PIN не должны попасть в состояние даже при ошибке.
type uiState struct {
	Locked   bool         `json:"locked"`
	Stopping bool         `json:"stopping"`
	Profile  *profileInfo `json:"profile"`
	Join     struct {
		PIN  bool `json:"pin"`
		QR   bool `json:"qr"`
		Busy bool `json:"busy"`
	} `json:"join"`
	Conn       string       `json:"conn"`
	Server     string       `json:"server"`
	Node       *string      `json:"node"`
	Relay      *string      `json:"relay"`
	Reroute    string       `json:"reroute"`
	RTT        *int64       `json:"rtt"`
	RX         *float64     `json:"rx"`
	TX         *float64     `json:"tx"`
	Servers    []serverInfo `json:"servers"`
	Error      *notice      `json:"error"`
	Mode       string       `json:"mode"`
	ModeHint   string       `json:"modeHint,omitempty"`
	Apps       []program    `json:"apps"`
	Version    string       `json:"version"`
	Update     *string      `json:"update"`
	Updating   string       `json:"updating,omitempty"`
	UpdateNote string       `json:"updateNote,omitempty"`
	Downloads  []download   `json:"downloads"`
	Options    options      `json:"opts"`
	Log        []string     `json:"log"`
}

type profileInfo struct {
	Network string `json:"network"`
	Device  string `json:"device"`
	Until   string `json:"until"`
	Guest   bool   `json:"guest,omitempty"`
	Pending bool   `json:"pending,omitempty"`
}
type serverInfo struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Country string `json:"country"`
	Host    string `json:"host"`
	RTT     *int64 `json:"rtt"`
}
type program struct {
	Path   string `json:"path"`
	Name   string `json:"name"`
	Icon   string `json:"icon"`
	On     bool   `json:"on"`
	System bool   `json:"system"`
}
type notice struct {
	Text  string `json:"text"`
	More  string `json:"more"`
	Local bool   `json:"local,omitempty"`
}
type download struct {
	Name    string  `json:"name"`
	Done    float64 `json:"done"`
	Size    int64   `json:"size"`
	Speed   float64 `json:"speed"`
	Streams int     `json:"streams"`
	State   string  `json:"state"`
	Note    string  `json:"note"`
}
type options struct {
	Kill      bool   `json:"kill"`
	V6        bool   `json:"v6"`
	Autostart bool   `json:"autostart"`
	Rate      string `json:"rate"`
	Transport string `json:"transport"`
	LockKill  bool   `json:"lockKill,omitempty"`
	LockV6    bool   `json:"lockV6,omitempty"`
}

type action struct {
	Name, ID, Mode, Path, Src, Key, Value, Link, PIN string
	On                                               bool
}

var errAction = errors.New("неизвестное действие или неверные параметры")

// Принимаем ровно поля нужного действия. В частности, отсутствие on
// не означает снятие выбора, а строка "false" не заменяет JSON false.
func parseAction(raw string) (action, error) {
	var a action
	if len(raw) > invite.MaxLength+8192 {
		return a, errAction
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return a, errAction
	}
	fields := map[string]any{}
	for dec.More() {
		key, err := dec.Token()
		if err != nil || len(fields) >= 3 || fields[key.(string)] != nil {
			return a, errAction
		}
		v, err := dec.Token()
		if err != nil {
			return a, errAction
		}
		switch x := v.(type) {
		case bool:
		case string:
			if strings.ContainsRune(x, 0) {
				return a, errAction
			}
		default:
			return a, errAction
		}
		fields[key.(string)] = v
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') || dec.Decode(new(any)) != io.EOF {
		return a, errAction
	}
	str := func(k string) string { s, _ := fields[k].(string); return s }
	a.Name = str("action")
	valid := false
	switch a.Name {
	case "connect", "addApp", "checkUpdate", "install", "copyLog", "newProfile", "openQR", "dismiss":
		valid = len(fields) == 1
	case "server":
		a.ID = str("id")
		valid = len(fields) == 2 && a.ID != "" && len(a.ID) <= 253
	case "mode":
		a.Mode = str("mode")
		valid = len(fields) == 2 && (a.Mode == "all" || a.Mode == "only" || a.Mode == "except")
	case "app":
		a.Path = str("path")
		a.On, valid = fields["on"].(bool)
		valid = valid && appvpn.ValidEXE(a.Path, true)
	case "download":
		a.Src = strings.TrimSpace(str("src"))
		valid = len(fields) == 2 && a.Src != "" && len(a.Src) <= 4096
	case "opt":
		a.Key, a.Value = str("key"), str("value")
		switch a.Key {
		case "kill", "v6", "autostart":
			a.On, valid = fields["value"].(bool)
		case "rate":
			switch a.Value {
			case "0", "50", "100", "300", "1000":
				valid = true
			}
		case "transport":
			valid = a.Value == "auto" || a.Value == "tcp" || a.Value == "quic"
		}
	case "join":
		a.Link, a.PIN = strings.TrimSpace(str("link")), str("pin")
		_, link := fields["link"].(string)
		_, pin := fields["pin"].(string)
		valid = link && pin && len(a.Link) <= invite.MaxLength && len(a.PIN) <= 128
	}
	if !valid {
		return action{}, errAction
	}
	return a, nil
}

// Все изменения между двумя отправками объединяются. При перезагрузке
// документа сбрасывается только последний JSON, ограничение частоты остаётся.
type outbox struct {
	last  []byte
	next  time.Time
	dirty bool
}

func (b *outbox) flush(now time.Time, s uiState, send func(string) error) error {
	if !b.dirty || now.Before(b.next) {
		return nil
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if !bytes.Equal(raw, b.last) {
		if err := send(string(raw)); err != nil {
			return err
		}
		b.next = now.Add(250 * time.Millisecond)
		b.last = raw
	}
	b.dirty = false
	return nil
}
