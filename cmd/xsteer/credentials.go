package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"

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
		text := credentialLines(prior, c)
		checked, key, e := conf.Parse(text, conf.RoleSpoke)
		if e != nil {
			return e
		}
		defer key.Wipe()
		if key.Priv != k.Priv || checked.Trust.Root != c.Trust.Root || !bytes.Equal(checked.Trust.Chain, c.Trust.Chain) || !bytes.Equal(checked.SignedNodes, c.SignedNodes) {
			return os.ErrInvalid
		}
		f, e := os.CreateTemp(filepath.Dir(path), ".xsteer-")
		if e != nil {
			return e
		}
		defer os.Remove(f.Name())
		if _, e = f.Write(text); e == nil {
			e = f.Sync()
		}
		if err := f.Close(); e == nil {
			e = err
		}
		if e == nil {
			e = os.Rename(f.Name(), path)
		}
		if e == nil {
			original = text
		}
		return e
	}
}

// Меняются только значения подписанных полей и рабочего имени. Строки с параметрами
// интерфейса, переносы, комментарии и закрытый ключ сохраняются дословно.
var profileLines = regexp.MustCompile(`(?i)(^|[\r\n])([ \t]*(ProviderRoot|Certificate|SNI)[ \t]*=[ \t]*|# XNodes64 )[^ \t\r\n]+`)

func credentialLines(old []byte, c *conf.Conf) []byte {
	return profileLines.ReplaceAllFunc(old, func(b []byte) []byte {
		match := profileLines.FindSubmatch(b)
		var value string
		switch {
		case bytes.EqualFold(match[3], []byte("SNI")):
			value = c.SNI
		case bytes.EqualFold(match[3], []byte("ProviderRoot")):
			value = conf.KeyEncode(c.Trust.Root)
		case bytes.EqualFold(match[3], []byte("Certificate")):
			value = hex.EncodeToString(c.Trust.Chain)
		default:
			value = base64.StdEncoding.EncodeToString(c.SignedNodes)
		}
		return append(bytes.Clone(b[:len(match[1])+len(match[2])]), value...)
	})
}
