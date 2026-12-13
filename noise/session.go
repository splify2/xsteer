package noise

import (
	"net"
	"time"

	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/wire"
)

// Session обслуживает одну согласованную службу. Один читатель и один
// писатель. Возвращённая нагрузка действительна до следующего чтения.
type Session struct {
	Initial bool // подключение по IP только для первичной регистрации
	// Только для выдачи файлов. Обработчик скорости доступен после Upgrade.
	SetReceive func(uint32)
	Pace       func(int) error
	S          *wire.Stream
	Tx, Rx     *Keys
	Channel    Channel
	Service    byte
	row        []byte
}

func (s *Session) Close() { s.Tx.Close(); s.Rx.Close() }
func NewSession(st *wire.Stream, tx, rx *Keys, ch Channel) *Session {
	tx.EnableEpochs()
	rx.EnableEpochs()
	st.Until = ch.Until
	id := byte(1)
	for id <= 16 && 1<<(id-1) != ch.Mask {
		id++
	}
	return &Session{S: st, Tx: tx, Rx: rx, Channel: ch, Service: id}
}
func (s *Session) Write(op byte, id uint32, b []byte) error {
	if !s.Channel.Valid() || len(b) > wire.MaxPlain-wire.ChannelHeader || op == 0 {
		return ErrChannel
	}
	// Буфер принадлежит единственному писателю до возврата WriteRaw.
	if s.row == nil {
		s.row = make([]byte, wire.RecHdr+wire.MaxRecord)
	}
	n := wire.ChannelHeader + len(b)
	record := s.row[:wire.RecHdr+n+wire.Tag]
	r := record[wire.RecHdr : wire.RecHdr+n]
	(wire.Frame{Service: s.Service, Op: op, ID: id}).Put(r)
	copy(r[wire.ChannelHeader:], b)
	return sealRecord(s.S, s.Tx, s.S.TxNext(), record)
}
func (s *Session) Read() (wire.Frame, []byte, error) {
	b, h, off, e := s.S.ReadRecord()
	if e != nil {
		return wire.Frame{}, nil, e
	}
	if !s.Channel.Valid() {
		return wire.Frame{}, nil, ErrChannel
	}
	p, e := s.Rx.Open(b, h, off)
	if e != nil {
		return wire.Frame{}, nil, e
	}
	return wire.ParseFrame(p, s.Service)
}
func Connect(nc net.Conn, priv, hub [32]byte, sni string, t provider.Trust, ch Channel) (*Session, error) {
	st := wire.NewStream(nc)
	hs := HS{Provider: true}
	defer hs.Wipe()
	nc.SetDeadline(time.Now().Add(10 * time.Second))
	defer nc.SetDeadline(time.Time{})
	hello, e := hs.ClientHello(priv, hub, sni, wire.MTUDefault, 0, true, false, nil)
	if e != nil {
		return nil, e
	}
	if e = st.WriteRaw(hello); e != nil {
		return nil, e
	}
	var acc []byte
	for i := 0; !ResponseComplete(acc); i++ {
		var h [wire.RecHdr]byte
		if e = st.ReadFull(h[:]); e != nil {
			return nil, e
		}
		n := int(h[3])<<8 | int(h[4])
		if i >= 5 || len(acc)+5+n > 4096 || h[0] == 0x15 {
			return nil, ErrFormat
		}
		acc = append(acc, h[:]...)
		acc = append(acc, make([]byte, n)...)
		if e = st.ReadFull(acc[len(acc)-n:]); e != nil {
			return nil, e
		}
	}
	tx, rx, _, e := hs.ClientFinish(acc)
	if e != nil {
		return nil, e
	}
	defer tx.Close()
	defer rx.Close()
	proof, e := hs.ClientConfirm(tx)
	if e != nil {
		return nil, e
	}
	if e = st.WriteRaw(proof); e != nil {
		return nil, e
	}
	tx, rx, e = hs.Upgrade(st, tx, rx, t, false, &ch)
	if e != nil {
		return nil, e
	}
	return NewSession(st, tx, rx, ch), nil
}
