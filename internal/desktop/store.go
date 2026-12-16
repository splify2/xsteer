package desktop

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
)

type Vault struct {
	Profiles    []Profile
	Current     int
	AutoConnect bool
	AutoUpdate  bool
}

type Store struct {
	Path               string
	Protect, Unprotect func([]byte) ([]byte, error)
}

func (s Store) Load() (Vault, error) {
	f, e := os.Open(s.Path)
	if errors.Is(e, os.ErrNotExist) {
		return Vault{}, nil
	}
	if e != nil {
		return Vault{}, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 4<<20+1))
	if e != nil || len(b) > 4<<20 {
		return Vault{}, errors.New("не прочитано хранилище")
	}
	b, e = s.Unprotect(b)
	if e != nil {
		return Vault{}, e
	}
	defer clear(b)
	var v Vault
	if json.Unmarshal(b, &v) != nil {
		return Vault{}, errProfile
	}
	if e := v.validate(); e != nil {
		return Vault{}, e
	}
	return v, nil
}

func (v Vault) validate() error {
	if v.Current < 0 || v.Current >= max(1, len(v.Profiles)) {
		return errProfile
	}
	for _, p := range v.Profiles {
		_, sec, err := p.Open()
		if err != nil {
			return err
		}
		sec.Wipe()
	}
	return nil
}

func (s Store) Save(v Vault) error {
	if e := v.validate(); e != nil {
		return e
	}
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	defer clear(b)
	sealed, e := s.Protect(b)
	if e != nil {
		return e
	}
	if len(sealed) > 4<<20 {
		return errors.New("хранилище профилей заполнено")
	}
	dir := filepath.Dir(s.Path)
	if e = os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	f, e := os.CreateTemp(dir, ".profiles-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(sealed); e == nil {
		e = f.Sync()
	}
	if e = errors.Join(e, f.Close()); e != nil {
		return e
	}
	return os.Rename(f.Name(), s.Path)
}
