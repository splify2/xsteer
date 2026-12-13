// Package invite кодирует переносимые ссылки xsteer 2. Секрет без PIN
// восстанавливается любым получателем ссылки.
package invite

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"github.com/splify2/xsteer/provider"
	"net/netip"
	"strings"

	"golang.org/x/crypto/argon2"
)

const Prefix = "xs2://2/"
const (
	Bootstrap = 1
	Device    = 2
	Join      = 3
	small     = 160
	named     = 384
	large     = 2048
	extended  = 65536
	wide      = 131072
	MaxLength = len(Prefix) + ((wide+64)*4+2)/3
)

var ErrLink = errors.New("неверная ссылка xsteer 2 или PIN")

type Target struct {
	Name             string
	Address          netip.AddrPort
	Token, Pin, Root [32]byte
}

func (t Target) Link(kind byte, pin string) (string, error) {
	if !t.Address.Addr().Is4() || t.Address.Port() == 0 || t.Root == [32]byte{} || t.Token == [32]byte{} || (kind != Bootstrap && kind != Join) {
		return "", ErrLink
	}
	b := binary.BigEndian.AppendUint16(t.Address.Addr().AsSlice(), t.Address.Port())
	b = append(b, t.Token[:]...)
	b = append(b, t.Pin[:]...)
	b = append(b, t.Root[:]...)
	if t.Name != "" {
		if _, _, ok := provider.SplitName(t.Name); !ok {
			return "", ErrLink
		}
		b = append(b, t.Name...)
	}
	return Seal(kind, b, pin)
}

func ParseTarget(b []byte) (t Target, err error) {
	if len(b) < 102 {
		return t, ErrLink
	}
	t.Name = string(b[102:])
	if _, _, ok := provider.SplitName(t.Name); t.Name != "" && !ok {
		return t, ErrLink
	}
	t.Address = netip.AddrPortFrom(netip.AddrFrom4([4]byte(b)), binary.BigEndian.Uint16(b[4:]))
	t.Token = [32]byte(b[6:])
	t.Pin = [32]byte(b[38:])
	t.Root = [32]byte(b[70:])
	if t.Address.Port() == 0 || t.Root == [32]byte{} || t.Token == [32]byte{} {
		return Target{}, ErrLink
	}
	return t, nil
}

func aead(header []byte, pin string) (cipher.AEAD, error) {
	if len(pin) > 128 {
		return nil, ErrLink
	}
	material := make([]byte, 32, 64)
	copy(material, header[:32])
	if pin != "" {
		extra := argon2.IDKey([]byte(pin), header[32:48], 3, 64*1024, 1, 32)
		material = append(material, extra...)
		clear(extra)
	}
	defer clear(material)
	key, err := hkdf.Key(sha256.New, material, header[32:48], Prefix, 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func Seal(kind byte, b []byte, pin string) (string, error) {
	var header [48]byte
	rand.Read(header[:])
	return seal(header, kind, b, pin)
}

func seal(header [48]byte, kind byte, b []byte, pin string) (string, error) {
	size := small
	if kind == Device {
		size = large
		if len(b) > large-3 {
			size = extended
		}
	} else if kind != Bootstrap && kind != Join {
		return "", ErrLink
	}
	if kind != Device && len(b) > 102 {
		size = named
	}
	offset := 3
	if kind == Device && len(b) > extended-3 {
		size, offset = wide, 5
	}
	if len(b) == 0 || len(b) > size-offset {
		return "", ErrLink
	}
	msg := make([]byte, size)
	defer clear(msg)
	msg[0] = kind
	if size == wide {
		binary.BigEndian.PutUint32(msg[1:], uint32(len(b)))
	} else {
		binary.BigEndian.PutUint16(msg[1:], uint16(len(b)))
	}
	copy(msg[offset:], b)
	a, e := aead(header[:], pin)
	if e != nil {
		return "", e
	}
	raw := a.Seal(header[:], header[32:44], msg, []byte(Prefix))
	return Prefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

func envelope(link string) ([]byte, error) {
	if !strings.HasPrefix(link, Prefix) || len(link) > MaxLength || strings.ContainsAny(link, "\r\n") {
		return nil, ErrLink
	}
	raw, e := base64.RawURLEncoding.Strict().DecodeString(link[len(Prefix):])
	if e != nil || (len(raw) != 64+small && len(raw) != 64+named && len(raw) != 64+wide && len(raw) != 64+extended && len(raw) != 64+large) {
		return nil, ErrLink
	}
	return raw, nil
}

// MayNeedPIN не обращается к сети. В xs2 нет открытого флага PIN.
// Повреждение шифротекста допустимой длины даёт такой же отказ GCM.
func MayNeedPIN(link string) bool {
	raw, err := envelope(link)
	if err != nil {
		return false
	}
	_, body, err := open(raw, "")
	clear(body)
	return err != nil
}

func Open(link, pin string) (byte, []byte, error) {
	raw, err := envelope(link)
	if err != nil {
		return 0, nil, err
	}
	return open(raw, pin)
}

func open(raw []byte, pin string) (byte, []byte, error) {
	a, e := aead(raw[:48], pin)
	if e != nil {
		return 0, nil, e
	}
	msg, e := a.Open(nil, raw[32:44], raw[48:], []byte(Prefix))
	if e != nil {
		return 0, nil, ErrLink
	}
	n := int(binary.BigEndian.Uint16(msg[1:]))
	offset := 3
	if len(msg) == wide {
		n, offset = int(binary.BigEndian.Uint32(msg[1:])), 5
		if n <= extended-3 {
			return 0, nil, ErrLink
		}
	}
	if n == 0 || n > len(msg)-offset || msg[0] < Bootstrap || msg[0] > Join || (msg[0] == Device) != (len(msg) == large || len(msg) == extended || len(msg) == wide) || (len(msg) == extended && n <= large-3) || (len(msg) == named && n <= 102) {
		return 0, nil, ErrLink
	}
	for _, v := range msg[offset+n:] {
		if v != 0 {
			return 0, nil, ErrLink
		}
	}
	return msg[0], msg[offset : offset+n], nil
}
