package node

import (
	"encoding/json"
	"slices"
	"strings"
	"unicode"

	"github.com/splify2/xsteer/xlink"
)

type retiringName struct {
	Name  string
	Until int64
}

func parseNames(raw string) ([]string, error) {
	names := strings.FieldsFunc(strings.ToLower(raw), func(r rune) bool { return unicode.IsSpace(r) || r == ',' || r == ';' })
	for i, v := range names {
		v = strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(v, "https://"), "http://"), "/")
		if !xlink.ValidSNI([]string{v}) {
			return nil, userError("«" + v + "» не подходит. Укажите домен с точкой без IP, порта и окончания .xst. В каждой части допустимы латинские буквы, цифры и дефис внутри")
		}
		names[i] = v
	}
	if !xlink.ValidSNI(names) {
		return nil, userError("Укажите от 1 до 16 разных доменов длиной до 127 знаков каждый")
	}
	return names, nil
}

func initialNames(c Config, root Key) ([]string, error) {
	if strings.TrimSpace(c.SNI) == "" {
		return []string{xlink.DefaultSNI(root)}, nil
	}
	return parseNames(c.SNI)
}

// Удалённые имена остаются только у издателей TLS. В каталог для
// клиентов и в новые приглашения они больше не попадают.
func (s *Network) retire(names []string, days int) error {
	var keep []retiringName
	for _, old := range s.Retiring {
		if old.Until > now() && !slices.Contains(names, old.Name) {
			keep = append(keep, old)
		}
	}
	for _, old := range s.SNI {
		if !slices.Contains(names, old) {
			keep = append(keep, retiringName{old, now() + int64(days)*86400})
		}
	}
	if len(keep) > 32 {
		return userError("Уже 32 имени в переходном периоде. Дождитесь окончания ближайшего срока")
	}
	s.Retiring = keep
	return nil
}

func (s *Network) validRetiring() bool {
	if len(s.Retiring) > 32 {
		return false
	}
	seen := slices.Clone(s.SNI)
	for _, r := range s.Retiring {
		if !xlink.ValidSNI([]string{r.Name}) || slices.Contains(seen, r.Name) || r.Until <= 0 || r.Until > now()+366*86400 {
			return false
		}
		seen = append(seen, r.Name)
	}
	return true
}

func (s *Network) tlsNames(m *Member) []string {
	names := slices.Clone(s.SNI)
	for _, old := range s.Retiring {
		names = append(names, old.Name)
	}
	if m.ID == s.Main {
		names = append(names, m.Address.Addr().String())
	}
	return names
}

const (
	mainPin     = 46
	signDetails = 47
)

type details struct {
	ID, DisplayName, Country string
}

func (d details) validate() error {
	if !xlink.ValidDisplayName(d.DisplayName) {
		return userError("Название сервера должно содержать до 48 знаков без управляющих символов")
	}
	if d.Country != "" && xlink.CountryName(d.Country) == "" {
		return userError("Выберите страну из списка или оставьте поле пустым")
	}
	return nil
}

func (s *Network) setDetails(d details) error {
	m := s.member(d.ID)
	if m == nil {
		return userError("Сервер не найден. Обновите страницу")
	}
	if err := d.validate(); err != nil {
		return err
	}
	m.DisplayName, m.Country = strings.TrimSpace(d.DisplayName), d.Country
	return nil
}

func (n *Node) updateDetails(s *Network, d details) error {
	if err := s.setDetails(d); err != nil {
		return err
	}
	if n.id == s.Main {
		k, err := n.root()
		if err != nil {
			return signingError
		}
		return s.sign(k)
	}
	req, _ := json.Marshal(d)
	b, err := meshRPC(*s.member(s.Main), s.TLSCA, n.data.Private, n.trust(s), signDetails, req)
	if err != nil {
		return signingError
	}
	var reply directoryReply
	if json.Unmarshal(b, &reply) != nil {
		return signingError
	}
	s.Signed, s.Roster = reply.Signed, reply.Roster
	s.Serial++
	if s.validate() != nil {
		return signingError
	}
	return nil
}

const signingError = userError("Не удалось подписать каталог. Проверьте связь с главной нодой и наличие файла root.key на ней")
