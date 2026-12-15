package conf

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/xlink"
)

// WithDirectory сохраняет адрес выхода, ключи, маршруты и явный выбор
// рабочего имени. Выбор прежнего основного следует за новым основным.
func (c *Conf) WithDirectory(raw []byte, trust provider.Trust) (*Conf, xlink.Directory, error) {
	var zero xlink.Directory
	now := uint64(time.Now().Unix())
	if len(c.Peers) != 1 || trust.Root != c.Trust.Root {
		return nil, zero, provider.ErrCert
	}
	old, err := xlink.Verify(c.SignedNodes, trust, now)
	if err != nil || len(old.SNI) == 0 {
		return nil, zero, provider.ErrCert
	}
	d, err := xlink.Verify(raw, trust, now)
	peer := c.Peers[0]
	n, ok := d.Find(peer.Pub)
	if err != nil || d.Start < old.Start || d.Serial <= old.Serial || d.Pool != old.Pool || d.CAHash != old.CAHash || d.CAHash != sha256.Sum256(c.TLSCA) || !ok || n.Name != peer.Name || n.Addr.Addr().String() != peer.Endpoint || int(n.Addr.Port()) != peer.EndpointPort {
		return nil, zero, provider.ErrCert
	}
	next := *c
	next.SignedNodes = bytes.Clone(raw)
	next.Trust.Names = d.Names()
	if c.SNI == old.WorkingNames(trust.Root)[0] || !slices.Contains(d.SNI, c.SNI) {
		next.SNI = d.SNI[0]
	}
	next.TLSName = next.SNI
	return &next, d, nil
}

// UpdateDirectoryFile меняет только две строки профиля. При смене ключа,
// провайдера или выборе другой ноды файл оставляем владельцу.
func UpdateDirectoryFile(path string, original *Conf, priv [32]byte, raw []byte) error {
	source, err := readProfile(path)
	if err != nil {
		return err
	}
	defer clear(source)
	c, s, err := Parse(source, RoleSpoke)
	if err != nil {
		return err
	}
	defer s.Wipe()
	if s.Priv != priv || c.Trust.Root != original.Trust.Root || c.Peers[0].Pub != original.Peers[0].Pub {
		return provider.ErrCert
	}
	next, _, err := c.WithDirectory(raw, c.Trust)
	if err != nil {
		return err
	}
	lines := strings.SplitAfter(string(source), "\n")
	for i, line := range lines {
		v := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(v, "# XNodes64 "), strings.HasPrefix(v, "# XNodesHex "):
			lines[i] = "# XNodes64 " + base64.StdEncoding.EncodeToString(raw) + "\n"
		default:
			if k, _, ok := strings.Cut(v, "="); ok && strings.EqualFold(strings.TrimSpace(k), "SNI") {
				lines[i] = "SNI = " + next.SNI + "\n"
			}
		}
	}
	out := []byte(strings.Join(lines, ""))
	defer clear(out)
	check, key, err := Parse(out, RoleSpoke)
	if err != nil {
		return err
	}
	defer key.Wipe()
	if key.Priv != priv || check.SNI != next.SNI || !bytes.Equal(check.SignedNodes, raw) {
		return provider.ErrCert
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".xsteer-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(out); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	current, err := readProfile(path)
	defer clear(current)
	if err != nil || !bytes.Equal(current, source) {
		return errors.New("профиль изменён во время обновления")
	}
	return os.Rename(f.Name(), path)
}

// RoutingBase нужен, когда из нового каталога исчез сам выход. Обычные
// WithDirectory/WithCredentials по-прежнему не меняют выбранный ключ.
// Результат служит только входом в одну из этих полных проверок.
func (c *Conf) RoutingBase(raw []byte, trust provider.Trust) *Conf {
	if len(c.Peers) != 1 || c.Peers[0].Name == "" || len(raw) < 4 || string(raw[:4]) != "XSN5" {
		return c
	}
	list, err := xlink.Verify(raw, trust, uint64(time.Now().Unix()))
	if err != nil || len(list.Nodes) == 0 {
		return c
	}
	p := c.Peers[0]
	if _, present := list.Find(p.Pub); present {
		return c
	}
	_, domain, ok := provider.SplitName(p.Name)
	if !ok {
		return c
	}
	n := list.Nodes[0]
	if _, zone, valid := provider.SplitName(n.Name); !valid || zone != domain {
		return c
	}
	next := *c
	next.Peers = slices.Clone(c.Peers)
	p.Pub, p.Name, p.Endpoint, p.EndpointPort = n.Key, n.Name, n.Addr.Addr().String(), int(n.Addr.Port())
	next.Peers[0] = p
	return &next
}
