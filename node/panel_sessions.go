package node

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"maps"
	"net/http"
	"os"
)

const (
	sessionIdle     = 12 * 60 * 60
	sessionLifetime = 7 * 24 * 60 * 60
	maxSessions     = 128
)

type session struct {
	CSRF            string
	Until, Absolute int64
}

// И в памяти, и на диске ключом служит только SHA-256 от значения cookie.
func sessionKey(sid string) string {
	h := sha256.Sum256([]byte(sid))
	return hex.EncodeToString(h[:])
}

func (p *panel) loadSessions() {
	b, err := os.ReadFile(p.n.path("sessions.json"))
	if os.IsNotExist(err) {
		return
	}
	var saved map[string]session
	if err != nil || json.Unmarshal(b, &saved) != nil || len(saved) > maxSessions {
		log.Print("Не удалось загрузить сеансы панели из sessions.json")
		return
	}
	t := now()
	for key, s := range saved {
		hash, err := hex.DecodeString(key)
		if err != nil || len(hash) != sha256.Size || !validSecret(s.CSRF) {
			continue
		}
		if t < s.Until && s.Until <= min(t+sessionIdle, s.Absolute) && s.Absolute <= t+sessionLifetime {
			p.sessions[key] = s
		}
	}
}

// Вызывается под p.mu. Новые сроки и состав сеансов видны только после записи.
func (p *panel) storeSessions(next map[string]session) error {
	b, err := json.Marshal(next)
	if err == nil {
		err = write(p.n.path("sessions.json"), b)
	}
	if err != nil {
		log.Printf("Не удалось сохранить сеансы панели: %v", err)
		return err
	}
	p.sessions = next
	return nil
}

func (p *panel) lookupSession(sid string) (session, bool) {
	if !validSecret(sid) {
		return session{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.sessions[sessionKey(sid)]
	return s, now() < s.Until && s.Until <= s.Absolute
}

func (p *panel) startSession(w http.ResponseWriter) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	t := now()
	next := maps.Clone(p.sessions)
	maps.DeleteFunc(next, func(_ string, s session) bool { return s.Until <= t })
	if len(next) >= maxSessions {
		w.WriteHeader(http.StatusTooManyRequests)
		return false
	}
	sid := secret()
	next[sessionKey(sid)] = session{CSRF: secret(), Until: t + sessionIdle, Absolute: t + sessionLifetime}
	if p.storeSessions(next) != nil {
		http.Error(w, "Не удалось сохранить сеанс. Повторите вход.", http.StatusInternalServerError)
		return false
	}
	cookie(w, "session", sid, sessionIdle)
	return true
}

func (p *panel) renewSession(w http.ResponseWriter, sid string, s session) {
	t := now()
	// До достижения абсолютного предела Until — это момент последнего
	// продления плюс допустимый простой.
	if s.Until == s.Absolute || t+sessionIdle-s.Until < 60 || t >= s.Until {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	key := sessionKey(sid)
	if p.sessions[key] != s { // Параллельный запрос уже продлил или завершил сеанс.
		return
	}
	s.Until = min(t+sessionIdle, s.Absolute)
	next := maps.Clone(p.sessions)
	next[key] = s
	if p.storeSessions(next) == nil {
		cookie(w, "session", sid, int(s.Until-t))
	}
}

func (p *panel) endSession(sid string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	next := maps.Clone(p.sessions)
	delete(next, sessionKey(sid))
	return p.storeSessions(next)
}
