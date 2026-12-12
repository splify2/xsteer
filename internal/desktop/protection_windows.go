package desktop

import (
	"encoding/json"
	"errors"
	"sync"
	"syscall"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	guardProvider = wf.ProviderID{Data1: 0xa5bc6d2b, Data2: 0xb114, Data3: 0x4608, Data4: [8]byte{0x96, 0x3c, 0x16, 0x1d, 0x5c, 0x32, 0xda, 0x51}}
	guardLayer    = wf.SublayerID{Data1: 0x693df927, Data2: 0xdddf, Data3: 0x47fb, Data4: [8]byte{0xb3, 0x7d, 0xbf, 0x8d, 0xf3, 0xfc, 0xcc, 0x29}}
	protectMu     sync.Mutex
)

const guardPath = `SOFTWARE\xsteer\Protection`

func ensureLayer(s *wf.Session) error {
	exists := syscall.Errno(windows.FWP_E_ALREADY_EXISTS)
	if err := s.AddProvider(&wf.Provider{ID: guardProvider, Name: "xsteer", Persistent: true}); err != nil && !errors.Is(err, exists) {
		return err
	}
	err := s.AddSublayer(&wf.Sublayer{ID: guardLayer, Provider: guardProvider, Name: "xsteer", Persistent: true, Weight: 0xffff})
	if errors.Is(err, exists) {
		return nil
	}
	return err
}

// Идентификаторы записываются до вызова BFE. При сбое в середине замены
// можно удалить как старую, так и частично добавленную новую группу.
func savedFilters(key registry.Key) ([]string, error) {
	ids, _, err := key.GetStringsValue("Filters")
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	return ids, err
}
func deleteFilters(s *wf.Session, ids []string) error {
	for _, raw := range ids {
		id, err := windows.GUIDFromString(raw)
		if err != nil {
			return err
		}
		err = s.DeleteRule(wf.RuleID(id))
		if err != nil && !errors.Is(err, syscall.Errno(windows.FWP_E_FILTER_NOT_FOUND)) {
			return err
		}
	}
	return nil
}
func persist(rules []rule) error {
	protectMu.Lock()
	defer protectMu.Unlock()
	key, _, err := registry.CreateKey(registry.LOCAL_MACHINE, guardPath, registry.READ|registry.WRITE)
	if err != nil {
		return err
	}
	defer key.Close()
	old, err := savedFilters(key)
	if err != nil {
		return err
	}
	fw, err := wf.New(&wf.Options{Name: "xsteer protection"})
	if err != nil {
		return err
	}
	defer fw.Close()
	if err = ensureLayer(fw); err != nil {
		return err
	}
	ids := make([]string, len(rules))
	for i := range ids {
		id, e := windows.GenerateGUID()
		if e != nil {
			return e
		}
		ids[i] = id.String()
	}
	// В журнале только параметры WFP, без ключей и профиля. При аварии
	// во время установки повторяем весь план до снятия прежних запретов.
	plan, err := json.Marshal(rules)
	if err != nil {
		return err
	}
	if err = key.SetBinaryValue("Plan", plan); err != nil {
		return err
	}
	if err = key.SetStringsValue("Filters", append(old, ids...)); err != nil {
		return err
	}
	if err = install(fw, 0, rules, ids); err != nil {
		if deleteFilters(fw, ids) == nil {
			key.SetStringsValue("Filters", old)
		}
		return err
	}
	if err = deleteFilters(fw, old); err != nil {
		return err
	}
	return key.SetStringsValue("Filters", ids)
}

// RecoverProtection восстанавливает и частично записанную группу. Пустое
// значение Plan сохраняется перед снятием защиты и означает явную команду.
func RecoverProtection() error {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, guardPath, registry.READ)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	data, _, err := key.GetBinaryValue("Plan")
	key.Close()
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var rules []rule
	if err = json.Unmarshal(data, &rules); err != nil {
		return err
	}
	if len(rules) == 0 {
		return ReleaseProtection()
	}
	return persist(rules)
}

func ReleaseProtection() error {
	protectMu.Lock()
	defer protectMu.Unlock()
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, guardPath, registry.READ|registry.WRITE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer key.Close()
	ids, err := savedFilters(key)
	if err != nil {
		return err
	}
	if err = key.SetBinaryValue("Plan", []byte("[]")); err != nil {
		return err
	}
	fw, err := wf.New(&wf.Options{Name: "xsteer cleanup"})
	if err != nil {
		return err
	}
	defer fw.Close()
	if err = deleteFilters(fw, ids); err != nil {
		return err
	}
	if err = key.DeleteValue("Filters"); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	if err = fw.DeleteSublayer(guardLayer); err != nil && !errors.Is(err, syscall.Errno(windows.FWP_E_SUBLAYER_NOT_FOUND)) {
		return err
	}
	if err = fw.DeleteProvider(guardProvider); err != nil && !errors.Is(err, syscall.Errno(windows.FWP_E_PROVIDER_NOT_FOUND)) {
		return err
	}
	return key.DeleteValue("Plan")
}
