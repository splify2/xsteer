package desktop

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/splify2/xsteer/client"
	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/tun"
	"github.com/splify2/xsteer/xlink"
)

const ServiceName = "XsteerTunnel"

type Command struct {
	Action  string
	Profile *Profile `json:",omitempty"`
}

type PathState struct {
	Relay    string `json:",omitempty"` // адрес входа из xlink, только для составного пути
	RTTUS    uint32 `json:",omitempty"`
	Slowdown string
	Reroute  string
}

type Status struct {
	Credentials                        *conf.Credentials `json:",omitempty"`
	DisplayName, Country               string
	Directory                          []byte `json:",omitempty"`
	Active, Connected, Stopping        bool
	Endpoint, Transport, Cipher, Error string
	Path                               PathState
	MTU                                int
	Sent, Received                     uint64
	Log                                []string
}

type Runner func(context.Context, Profile, *Controller) error

// Один туннель на машину. Пока очистка не закончена, новый запуск запрещён.
type Controller struct {
	device      [32]byte
	previous    xlink.Route
	permitted   endpoints
	directory   xlink.Directory
	live        atomic.Pointer[Profile]
	ReleaseIdle func() error
	mu          sync.Mutex
	run         Runner
	status      Status
	cancel      context.CancelFunc
	done        chan struct{}
	current     *client.Client
	full        bool
}

func NewController(run Runner) *Controller { return &Controller{run: run} }

func (c *Controller) Ready(live *client.Client) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.current = live
}
func (c *Controller) Negotiated(i client.StreamInfo) {
	c.mu.Lock()
	if i.Connection == 0 {
		c.status.Transport = i.Transport
		c.status.Cipher = i.Cipher
		if p := c.live.Load(); p != nil && p.AutoNode && i.Channel.Peer.Name != "" {
			for j, node := range p.Nodes {
				if node.Endpoint == i.Channel.Peer.Name && node.Key == conf.KeyEncodeURL(i.Channel.Peer.Key) {
					selected := *p
					selected.Selected = j
					c.live.Store(&selected)
					c.status.Endpoint = node.Endpoint
					if v, ok := c.directory.Find(i.Channel.Peer.Key); ok {
						c.status.DisplayName, c.status.Country = v.DisplayName, v.Country
					}
					break
				}
			}
		}
	}
	c.mu.Unlock()
	if i.Channel.Mask != 0 {
		c.Logf("xsteer 2, %s, X25519 + ML-KEM-768, маска 0x%02x, хаб %s до %s",
			i.Transport, i.Channel.Mask, conf.KeyFP(i.Channel.Peer.Key), date(i.Channel.Peer.End))
	}
}

func (c *Controller) Logf(format string, args ...any) {
	line := fmt.Sprintf(format, args...)
	if len(line) > 512 {
		line = line[:512]
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.status.Log = append(c.status.Log, time.Now().Format("15:04:05")+"  "+line)
	if len(c.status.Log) > 80 {
		c.status.Log = c.status.Log[1:]
	}
}

func (c *Controller) Snapshot() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.status
	st.Log = append([]string(nil), st.Log...)
	if c.current != nil {
		live := c.current.StateNow()
		st.Connected = live.Up && (!c.full || c.current.DefaultRouteActive()) && !st.Stopping
		st.MTU, st.Sent, st.Received = live.MTU, live.TXBytes, live.RXBytes
		if len(live.Paths) > 0 {
			st.Path = pathState(live.Paths[0])
		}
	}
	return st
}

func pathState(path client.PathStatus) (out PathState) {
	r := path.Local
	out.RTTUS = r.RTT
	switch r.Class {
	case xlink.Plateau:
		out.Slowdown = fmt.Sprintf("полка %.1f Мбит/с (%d%%)", float64(r.Shelf)/1000, r.Confidence)
	case xlink.Congestion:
		out.Slowdown = "перегрузка пути"
	case xlink.Endpoint:
		out.Slowdown = "предел стороны"
	default:
		out.Slowdown = "мало данных"
	}
	if r.Action != 0 {
		out.Reroute = path.Summary
		if r.Action == 2 {
			out.Relay = path.Entry
		}
	}
	if r.Switch != nil {
		out.Reroute = r.Switch.Reason.Text() + " · " + path.Summary
		if r.Switch.To.Entry != r.Switch.To.Exit {
			out.Relay = path.Entry
		}
	}
	return out
}

func (c *Controller) start(parent context.Context, p Profile) error {
	cfg, s, e := p.TunnelConfig()
	if e != nil {
		return e
	}
	device := Public(s)
	s.Wipe()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cancel != nil || parent.Err() != nil {
		return errors.New("туннель уже запущен или служба останавливается")
	}
	ctx, cancel := context.WithCancel(parent)
	c.cancel = cancel
	c.done = make(chan struct{})
	if c.device != device {
		c.previous = xlink.Route{}
	}
	c.device = device
	c.permitted = p.endpoints(cfg)
	c.full = p.Policy.Full
	c.status = Status{Active: true, Endpoint: p.Nodes[p.Selected].Endpoint}
	c.directory = c.status.server(cfg)
	p.live = &c.live
	c.live.Store(&p)
	go func() {
		defer cancel()
		err := c.run(ctx, p, c)
		c.mu.Lock()
		defer c.mu.Unlock()
		c.cancel = nil
		if c.current != nil {
			if route := c.current.StateNow().Route; route.Entry.IsValid() {
				c.previous = route
			}
		}
		c.current = nil
		c.live.Store(nil)
		c.status.Active = false
		c.status.Stopping = false
		if err != nil && !errors.Is(err, context.Canceled) {
			c.status.Error = err.Error()
		}
		close(c.done)
	}()
	return nil
}

func (c *Controller) Stop() <-chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cancel != nil {
		c.status.Stopping = true
		c.cancel()
		return c.done
	}
	done := make(chan struct{})
	close(done)
	return done
}

func (c *Controller) Handle(ctx context.Context, cmd Command) Status {
	var e error
	switch {
	case cmd.Action == "status" && cmd.Profile == nil:
	case cmd.Action == "stop" && cmd.Profile == nil:
		c.mu.Lock()
		if c.cancel == nil && c.ReleaseIdle != nil {
			e = c.ReleaseIdle()
		} else if c.cancel != nil {
			c.status.Stopping = true
			c.cancel()
		}
		c.mu.Unlock()
	case cmd.Action == "start" && cmd.Profile != nil:
		e = c.start(ctx, *cmd.Profile)
	default:
		e = errors.New("неизвестная команда службы")
	}
	st := c.Snapshot()
	if e != nil {
		st.Error = e.Error()
	}
	return st
}

// Явная граница сообщения исключает неограниченное чтение из канала.
// В сообщении идут и профиль, и до 256 полных имён с ключами.
const frameLimit = 256 << 10

func writeMessage(w io.Writer, v any) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	defer clear(b)
	if len(b) > frameLimit {
		return errors.New("слишком большое сообщение")
	}
	if _, e = w.Write(binary.BigEndian.AppendUint32(nil, uint32(len(b)))); e != nil {
		return e
	}
	_, e = w.Write(b)
	return e
}
func readMessage(r io.Reader, v any) error {
	var size [4]byte
	if _, e := io.ReadFull(r, size[:]); e != nil {
		return e
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 || n > frameLimit {
		return errors.New("неверная длина сообщения")
	}
	b := make([]byte, n)
	defer clear(b)
	if _, e := io.ReadFull(r, b); e != nil {
		return e
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if e := dec.Decode(v); e != nil {
		return e
	}
	if dec.Decode(new(any)) != io.EOF {
		return errors.New("лишние данные")
	}
	return nil
}

func (c *Controller) updateCatalog(raw []byte) error {
	p := c.live.Load()
	if p == nil {
		return errProfile
	}
	next, err := p.ApplyDirectory(raw)
	if err != nil {
		return err
	}
	cfg, s, err := next.Open()
	if err != nil {
		return err
	}
	s.Wipe()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.status.Directory = raw
	c.directory = c.status.server(cfg)
	c.live.Store(&next)
	return nil
}

func (c *Controller) runClient(ctx context.Context, cfg *conf.Conf, sec *conf.Secrets, dev tun.Device, full, kill bool, control Control) error {
	var streamState func(int)
	if d, ok := dev.(interface{ StreamState(int) }); ok {
		streamState = d.StreamState
	}
	// В xsteer 2 единственную очередь TUN читает нулевой путь.
	conns := 1
	if cfg.Provider {
		conns = 0
	}
	p := c.live.Load()
	pinned := p == nil || !p.AutoNode
	var prev xlink.Route
	if pinned && c.previous.Exit.IsValid() && c.previous.Exit.String() != fmt.Sprintf("%s:%d", cfg.Peers[0].Endpoint, cfg.Peers[0].EndpointPort) {
		prev = c.previous
	}
	return client.Run(ctx, client.Options{
		Pinned: pinned, Previous: prev, AllowEndpoint: c.permitted.permits,
		Credentials: func(u conf.Credentials) error {
			p := c.live.Load()
			if p == nil {
				return errProfile
			}
			next, err := p.UpdateCredentials(u)
			if err != nil {
				return err
			}
			current, s, err := next.Open()
			if err != nil {
				return err
			}
			s.Wipe()
			c.mu.Lock()
			defer c.mu.Unlock()
			c.status.Credentials = &u
			c.directory = c.status.server(current)
			c.live.Store(&next)
			return nil
		},
		StreamState: streamState, SaveDirectory: c.updateCatalog,
		Conf: cfg, Sec: sec, Stream: true, Managed: true, GuardDefault: full, KeepDefaultRoute: kill, FixedEndpoint: len(c.permitted) == 0,
		Conns: conns, Devs: []tun.Device{dev}, ExternalDeviceOwner: true, AESPreferred: true,
		DialControl: control, Ready: c.Ready, Logf: c.Logf, Negotiated: c.Negotiated,
	})
}
