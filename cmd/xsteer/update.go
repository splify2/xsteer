package main

import (
	"bytes"
	"os"
	"path/filepath"

	"github.com/splify2/xsteer/conf"
)

// Не затираем правки оператора, ссылки и не-файловый ввод.
func persistCredentials(path string, sec *conf.Secrets) func(conf.Credentials) error {
	info, e := os.Lstat(path)
	if e != nil || !info.Mode().IsRegular() {
		return nil
	}
	original, e := os.ReadFile(path)
	if e != nil || !bytes.Contains(original, []byte("# XNodes64 ")) {
		return nil
	}
	return func(u conf.Credentials) error {
		prior, e := os.ReadFile(path)
		if e != nil || !bytes.Equal(prior, original) {
			return os.ErrInvalid
		}
		c, k, e := conf.Parse(prior, conf.RoleSpoke)
		if e != nil {
			return e
		}
		defer k.Wipe()
		if k.Priv != sec.Priv {
			return os.ErrInvalid
		}
		c, e = c.WithCredentials(u, k.Priv)
		if e != nil {
			return e
		}
		text, e := conf.Render(c, k)
		if e != nil {
			return e
		}
		f, e := os.CreateTemp(filepath.Dir(path), ".xsteer-")
		if e != nil {
			return e
		}
		defer os.Remove(f.Name())
		if _, e = f.WriteString(text); e == nil {
			e = f.Sync()
		}
		if err := f.Close(); e == nil {
			e = err
		}
		if e == nil {
			e = os.Rename(f.Name(), path)
		}
		if e == nil {
			original = []byte(text)
		}
		return e
	}
}
