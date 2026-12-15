package noise

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
	"sync"
	"time"

	"github.com/splify2/xsteer/wire"
)

// См. docs/admission.md. Жетон даёт приоритет только при допуске.
// IK, проверка времени, прав и цепочек остаются обязательными.
const (
	FlagReconnect   = 0x02 // только в ответе IK
	reconnectMask   = 0x4000
	reconnectMarker = "XSR1"
	tokenTTL        = 10 * time.Minute
	tokenSize       = 24
	sealedToken     = tokenSize + wire.Tag
)

type reconnectToken [tokenSize]byte
type tokenID struct{ hub, device [32]byte }

func makeToken(priv, device [32]byte, ip netip.Addr, issued int64) (t reconnectToken) {
	binary.BigEndian.PutUint64(t[:8], uint64(issued))
	derive := hmac.New(sha256.New, priv[:])
	derive.Write([]byte("xsteer/2 reconnect v1"))
	mac := hmac.New(sha256.New, derive.Sum(nil))
	mac.Write(device[:])
	mac.Write(ip.Unmap().AsSlice())
	mac.Write(t[:8])
	copy(t[8:], mac.Sum(nil))
	return
}

func (hs *HS) CheckReconnect(ip netip.Addr, now time.Time) (offered, valid bool) {
	if !hs.offered {
		return false, false
	}
	issued := int64(binary.BigEndian.Uint64(hs.token[:8]))
	if !ip.IsValid() || issued > now.Unix() || issued <= now.Add(-tokenTTL).Unix() {
		return true, false
	}
	expected := makeToken(hs.sPriv, hs.PeerStatic, ip, issued)
	return true, hmac.Equal(hs.token[:], expected[:])
}

// Кэш всех путей клиента. В памяти живут только публичные идентификаторы
// и короткие жетоны. Повторный запуск равносилен первому подключению.
type cachedToken struct {
	token reconnectToken
	until time.Time
}

var reconnectCache = struct {
	sync.Mutex
	entries map[tokenID]cachedToken
}{entries: make(map[tokenID]cachedToken)}

func (id tokenID) lookup() (reconnectToken, bool) {
	reconnectCache.Lock()
	defer reconnectCache.Unlock()
	item, ok := reconnectCache.entries[id]
	if ok && !time.Now().Before(item.until) {
		delete(reconnectCache.entries, id)
		ok = false
	}
	return item.token, ok
}

func (id tokenID) store(t reconnectToken) {
	reconnectCache.Lock()
	defer reconnectCache.Unlock()
	m := reconnectCache.entries
	if _, ok := m[id]; !ok && len(m) >= 256 {
		var oldest tokenID
		var until time.Time
		for k, v := range m {
			if until.IsZero() || v.until.Before(until) {
				oldest, until = k, v.until
			}
		}
		delete(m, oldest)
	}
	m[id] = cachedToken{t, time.Now().Add(tokenTTL)}
}

// Ключ session_id уникален для msg1. Номер 0 занят самим session_id.
// Шифротекст расширения входит в его AAD и в транскрипт IK.
func (hs *HS) sealReconnect(out []byte, t reconnectToken) error {
	if len(out) < sealedToken {
		return ErrSmall
	}
	k, e := hs.authKey()
	if e != nil {
		return e
	}
	defer k.Close()
	copy(out, t[:])
	_, e = k.Seal(out[:sealedToken], len(t), []byte(reconnectMarker), 1)
	return e
}

func (hs *HS) readReconnect(ak *Keys, ext []byte) {
	hs.offered = true
	if len(ext) < sealedToken {
		return
	}
	// ServerRead не меняет байты транскрипта.
	b := [sealedToken]byte(ext)
	if plain, e := ak.Open(b[:], []byte(reconnectMarker), 1); e == nil {
		copy(hs.token[:], plain)
	}
}
