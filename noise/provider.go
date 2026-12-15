package noise

import (
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"time"

	"github.com/splify2/xsteer/internal/qos"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/wire"
	"golang.org/x/crypto/hkdf"
)

const FlagProvider = 0x10
const FlagPath = 0x40
const FlagSwitch = 0x04 // XSW1, только в ответе IK вместе с FlagPath

// В несведённых версиях xroute и xadmit ответ с Path и 0x02
// неоднозначен. Обе принимают обычную маску Upgrade. Объединённый
// сервер с Path всегда объявляет отдельный бит XSW1.
func (p Payload) supportsReconnect() bool {
	return p.Flags&FlagReconnect != 0 && (p.Flags&FlagPath == 0 || p.Flags&FlagSwitch != 0)
}

// В ответе хаба младшие биты свободны. В предложении клиента это
// по-прежнему номер соединения. Старому хабу посылаем обычную маску.
const FlagReceive = 0x01
const receiveMask = 0x8000
const MaxReceiveKbps = 10_000_000

const PathMode = 3
const MeshMode = 4
const ProbeMode = 5

func SupportsPath(t provider.Trust) bool {
	a, e := provider.ParseChain(t.Chain)
	return e == nil && a[len(a)-1].Rights&provider.Link != 0
}

// Mesh — xlink между двумя хабами с проверкой обеих ролей (XS_MESH в steer).
const Mesh = MeshMode

func (hs *HS) providerFlag() byte {
	if hs.Provider {
		return FlagProvider
	}
	return 0
}

type Channel struct {
	Receive     bool // запросить расширение даже с нулевой скоростью, после Upgrade — результат согласования
	ReceiveKbps uint32
	Mask        uint16
	Mode        byte
	Until       uint64
	Peer        provider.Cert
}

func (c Channel) Valid() bool { return uint64(time.Now().Unix()) < c.Until }
func (c Channel) allowed() bool {
	switch c.Mode {
	case 0:
		return c.Mask == provider.Tun || c.Mask == provider.Link || c.Mask == provider.Down || c.Mask == provider.DNS || c.Mask == provider.Lossless
	case 1:
		return c.Mask == provider.Link
	case PathMode:
		return c.Mask == provider.Tun
	case MeshMode, ProbeMode:
		return c.Mask == provider.Link
	case 2:
		return c.Mask == provider.Down
	}
	return false
}

var ErrChannel = errors.New("xsteer 2 — недопустимая служба или формат сообщения")

func sendInner(s *wire.Stream, k *Keys, n uint64, b []byte) error {
	r := make([]byte, wire.RecHdr+len(b)+wire.Tag)
	copy(r[wire.RecHdr:], b)
	return sealRecord(s, k, n, r)
}
func sealRecord(s *wire.Stream, k *Keys, n uint64, r []byte) error {
	return sealAfter(s, k, n, r, 0)
}

func sealAfter(s *wire.Stream, k *Keys, n uint64, buf []byte, prefix int) error {
	if err := s.CheckWrite(len(buf)); err != nil {
		return err
	}
	r := buf[prefix:]
	size := len(r) - wire.RecHdr
	if err := wire.RecBuild(r, size); err != nil {
		return err
	}
	if _, err := k.Seal(r[wire.RecHdr:], size-wire.Tag, r[:wire.RecHdr], n); err != nil {
		clear(r)
		return err
	}
	return s.WriteRaw(buf)
}
func readInner(s *wire.Stream, k *Keys, n uint64) ([]byte, error) {
	b, h, _, e := s.ReadRecord()
	if e != nil {
		return nil, e
	}
	return k.Open(b, h, n)
}

// Upgrade поглощает оба временных ключа IK даже при отказе. Маска на
// сервере ограничивает выбор клиента только включёнными обработчиками.
// Ненулевой Mode на сервере дополнительно требует именно этот режим.
func (hs *HS) Upgrade(s *wire.Stream, tx, rx *Keys, t provider.Trust, server bool, c *Channel) (*Keys, *Keys, error) {
	return hs.upgrade(s, tx, rx, t, server, c, false)
}

// UpgradeClient вызывается до отправки Finished IK. Две независимые записи
// идут одним Write, их счётчики и аутентифицируемые заголовки не меняются.
func (hs *HS) UpgradeClient(s *wire.Stream, tx, rx *Keys, t provider.Trust, c *Channel) (*Keys, *Keys, error) {
	return hs.upgrade(s, tx, rx, t, false, c, true)
}

func (hs *HS) upgrade(s *wire.Stream, tx, rx *Keys, t provider.Trust, server bool, c *Channel, confirm bool) (*Keys, *Keys, error) {
	defer tx.Close()
	defer rx.Close()
	if !hs.Provider || hs.Peer.Flags&FlagProvider == 0 {
		return nil, nil, ErrVersion
	}
	now := uint64(time.Now().Unix())
	local, e := pubOf(hs.sPriv)
	if e != nil {
		return nil, nil, e
	}
	var offer, reply, ss []byte
	var reconnect bool
	var dk *mlkem.DecapsulationKey768
	if server {
		offer, e = readInner(s, rx, 1)
		if e != nil {
			return nil, nil, e
		}
		if len(offer) < 4+mlkem.EncapsulationKeySize768 || offer[0] != 2 {
			return nil, nil, ErrChannel
		}
		m := binary.BigEndian.Uint16(offer[2:])
		reconnect = m&reconnectMask != 0
		if reconnect {
			if !hs.ReconnectIP.IsValid() {
				return nil, nil, ErrChannel
			}
			m &^= reconnectMask
		}
		c.Receive, c.ReceiveKbps = m&receiveMask != 0, 0
		if c.Receive {
			if hs.ReceiveFlag&FlagReceive == 0 {
				return nil, nil, ErrChannel
			}
			m &^= receiveMask
		}
		if m&c.Mask != m || c.Mode != 0 && c.Mode != offer[1] {
			return nil, nil, ErrChannel
		}
		c.Mode, c.Mask = offer[1], m
	} else {
		c.Receive = hs.Peer.Flags&FlagReceive != 0 && (c.Receive || c.ReceiveKbps != 0)
	}
	if !c.allowed() || c.Receive && c.Mask != provider.Down && c.Mask != provider.Tun && c.Mode != ProbeMode {
		return nil, nil, ErrChannel
	}
	cert := c.Mode == 0 || c.Mode >= PathMode
	if !server {
		reconnect = hs.Peer.supportsReconnect() && cert && c.Mode != MeshMode
	}
	if reconnect && (!cert || c.Mode == MeshMode) {
		return nil, nil, ErrChannel
	}
	need := c.Mask
	if c.Mode == PathMode {
		need |= provider.Link
	}
	if server || cert {
		me, e := t.Verify(t.Chain, local, server || c.Mode == MeshMode, need, now)
		if e != nil {
			return nil, nil, e
		}
		c.Until = me.End
	} else {
		c.Until = ^uint64(0)
	}
	if server {
		chain := offer[4+mlkem.EncapsulationKeySize768:]
		if c.Receive {
			if len(chain) < 4 {
				return nil, nil, ErrChannel
			}
			c.ReceiveKbps = binary.BigEndian.Uint32(chain)
			if c.ReceiveKbps > MaxReceiveKbps {
				return nil, nil, ErrChannel
			}
			chain = chain[4:]
		}
		if cert {
			c.Peer, e = t.Verify(chain, hs.PeerStatic, c.Mode == MeshMode, need, now)
			if e != nil {
				return nil, nil, e
			}
			c.Until = min(c.Until, c.Peer.End)
		} else if len(chain) != 0 {
			return nil, nil, ErrChannel
		}
		ek, e := mlkem.NewEncapsulationKey768(offer[4 : 4+mlkem.EncapsulationKeySize768])
		if e != nil {
			return nil, nil, e
		}
		secret, ct := ek.Encapsulate()
		ss = secret
		defer clear(ss)
		reply = append(append(append([]byte{}, offer[:4]...), ct...), t.Chain...)
		if e = sendInner(s, tx, 1, reply); e != nil {
			return nil, nil, e
		}
	} else {
		dk, e = mlkem.GenerateKey768()
		if e != nil {
			return nil, nil, e
		}
		offer = append([]byte{2, c.Mode, byte(c.Mask >> 8), byte(c.Mask)}, dk.EncapsulationKey().Bytes()...)
		if reconnect {
			offer[2] |= reconnectMask >> 8
		}
		if c.Receive {
			if c.ReceiveKbps > MaxReceiveKbps {
				return nil, nil, ErrChannel
			}
			offer[2] |= receiveMask >> 8
			offer = binary.BigEndian.AppendUint32(offer, c.ReceiveKbps)
		}
		if cert {
			offer = append(offer, t.Chain...)
		}
		prefix := 0
		if confirm {
			prefix = finRec
		}
		buf := make([]byte, prefix+wire.RecHdr+len(offer)+wire.Tag)
		if confirm {
			if e = hs.clientConfirm(tx, buf[:prefix]); e != nil {
				return nil, nil, e
			}
		}
		copy(buf[prefix+wire.RecHdr:], offer)
		if e = sealAfter(s, tx, 1, buf, prefix); e != nil {
			return nil, nil, e
		}
		reply, e = readInner(s, rx, 1)
		if e != nil {
			return nil, nil, e
		}
		if len(reply) < 4+mlkem.CiphertextSize768 || [4]byte(reply) != [4]byte(offer) {
			return nil, nil, ErrChannel
		}
		c.Peer, e = t.Verify(reply[4+mlkem.CiphertextSize768:], hs.rs, true, need, now)
		if e != nil {
			return nil, nil, e
		}
		c.Until = min(c.Until, c.Peer.End)
		if c.Peer.Name != t.Names[hs.rs] {
			return nil, nil, provider.ErrCert
		}
		if c.Mask == provider.Tun {
			// readInner переиспользует буфер при чтении Finished.
			hs.PeerChain = append([]byte(nil), reply[4+mlkem.CiphertextSize768:]...)
		}
		ss, e = dk.Decapsulate(reply[4 : 4+mlkem.CiphertextSize768])
		if e != nil {
			return nil, nil, e
		}
		defer clear(ss)
	}
	// Буфер чтения живёт до следующей записи. Сначала завершаем хеш.
	digest := hs.mixHybrid(offer, reply, ss)
	a, b, e := hs.split()
	if e != nil {
		return nil, nil, e
	}
	if server {
		a, b = b, a
	}
	if !server {
		e = sendInner(s, a, 0, digest)
	}
	var received reconnectToken
	if e == nil {
		var check []byte
		check, e = readInner(s, b, 0)
		if e == nil && !server && reconnect {
			if len(check) != len(digest)+tokenSize {
				e = ErrAuth
			} else {
				copy(received[:], check[len(digest):])
				check = check[:len(digest)]
			}
		}
		if e == nil && subtle.ConstantTimeCompare(digest, check) != 1 {
			e = ErrAuth
		}
	}
	if e == nil && server {
		if !c.Valid() {
			e = provider.ErrCert
		} else {
			if reconnect {
				token := makeToken(hs.sPriv, hs.PeerStatic, hs.ReconnectIP, time.Now().Unix())
				digest = append(digest, token[:]...)
			}
			e = sendInner(s, a, 0, digest)
		}
	}
	if e == nil && !c.Valid() {
		e = provider.ErrCert
	}
	if e != nil {
		a.Close()
		b.Close()
		return nil, nil, e
	}
	if !server && reconnect {
		(tokenID{hs.rs, local}).store(received)
	}
	return a, b, nil
}

// mixHybrid связывает обе расшифрованные записи и секрет ML-KEM с IK.
func (hs *HS) mixHybrid(offer, reply, ss []byte) []byte {
	h := sha256.New()
	h.Write(hs.h[:])
	h.Write(offer)
	h.Write(reply)
	digest := h.Sum(nil)
	var input [72]byte
	copy(input[:], "xsteer/2")
	copy(input[8:], ss)
	copy(input[40:], digest)
	prk := hkdf.Extract(sha256.New, input[:], hs.ck[:])
	clear(input[:])
	copy(hs.ck[:], prk)
	clear(prk)
	return digest
}

// WriteTun занимает место под заголовок перед пакетом в том же буфере.
func (k *Keys) WriteTun(s *wire.Stream, row []byte, n int) error {
	rec, err := k.sealTun(s, row, n, 0)
	if err != nil {
		return err
	}
	return s.WriteRaw(rec)
}

// WriteOrdered сохраняет отдельный заголовок и тег каждого кадра 07.
// Смещение следующей записи учитывает ещё не переданные байты серии.
// Единственным отправителем остаётся писатель пути под замком сессии.
func (k *Keys) WriteOrdered(s *wire.Stream, q *qos.Queue, first *qos.Packet, scratch []byte) (count, total int, err error) {
	const maxRecord = wire.RecHdr + wire.ChannelHeader + qos.MaxPacket + wire.Tag
	row, size := first.Record()
	rec, err := k.sealTun(s, row, size, 0)
	if err != nil {
		return 0, 0, err
	}
	count, total = 1, size
	used := 0
	for count < wire.BatchFramesMax && len(scratch) >= len(rec)+maxRecord {
		p := q.NextOrdered()
		if p == nil {
			break
		}
		if count == 1 {
			used = copy(scratch, rec)
		}
		row, size = p.Record()
		next, e := k.sealTun(s, row, size, used)
		if e != nil {
			p.Release()
			return 0, 0, e
		}
		used += copy(scratch[used:], next)
		p.Release()
		rec = scratch[:used]
		count++
		total += size
	}
	return count, total, s.WriteRaw(rec)
}

func (k *Keys) sealTun(s *wire.Stream, row []byte, n, offset int) ([]byte, error) {
	p := wire.HdrRoom
	if s.Until != 0 {
		if s.Expired() {
			return nil, wire.ErrChannel
		}
		p -= wire.ChannelHeader
		(wire.Frame{Service: 1, Op: 1}).Put(row[p:])
		n += wire.ChannelHeader
	}
	r := row[p-wire.RecHdr : p+n+wire.Tag]
	if e := s.CheckWrite(offset + len(r)); e != nil {
		return nil, e
	}
	if e := wire.RecBuild(r, n+wire.Tag); e != nil {
		return nil, e
	}
	if _, e := k.Seal(r[wire.RecHdr:], n, r[:wire.RecHdr], s.TxNext()+uint64(offset)); e != nil {
		return nil, e
	}
	return r, nil
}

// Вызывает владелец передающего направления xtun. Отдельного счётчика нет.
func (k *Keys) WriteLink(s *wire.Stream, op byte, id uint32, b []byte) error {
	if s.Expired() || len(b) > wire.MaxPlain-wire.ChannelHeader {
		return ErrChannel
	}
	row := make([]byte, wire.RecHdr+wire.ChannelHeader+len(b)+wire.Tag)
	(wire.Frame{Service: 2, Op: op, ID: id}).Put(row[wire.RecHdr:])
	copy(row[wire.RecHdr+wire.ChannelHeader:], b)
	return sealRecord(s, k, s.TxNext(), row)
}
