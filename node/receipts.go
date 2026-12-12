package node

import "slices"

// Получение каталога учитываем только по номеру, который устройство
// вернуло в аутентифицированном отчёте. Все вызовы под n.mu.
func (n *Node) receipt(d *Device, serial uint64) {
	if serial == 0 || serial != n.data.Network.Serial || d.Catalog == serial {
		return
	}
	if n.receipts == nil {
		n.receipts = make(map[string]uint64)
	}
	n.receipts[d.ID] = serial
}

func (n *Node) pending(s *Network) int {
	count := 0
	for _, d := range s.Devices {
		t := s.token(d.Token)
		if !d.Revoked && len(d.Chain) > 0 && t != nil && !t.Revoked && t.Until > now() && d.Catalog != s.Serial && n.receipts[d.ID] != s.Serial {
			count++
		}
	}
	return count
}

// Пакетная запись во время очередной синхронизации, без полной
// перезаписи большого снимка на каждый отчёт.
func (n *Node) flushReceipts() error {
	if len(n.receipts) == 0 {
		return nil
	}
	s := n.data.Network
	s.Devices = slices.Clone(s.Devices)
	for id, v := range n.receipts {
		if i, ok := s.index.devices[id]; ok && v == s.Serial {
			s.Devices[i].Catalog = v
		}
	}
	s.Revision++
	if err := n.save(s); err != nil {
		return err
	}
	clear(n.receipts)
	return nil
}

func (n *Node) addReceipts(req *heartbeat, s *Network) {
	req.Catalog = s.Serial
	for id, v := range n.receipts {
		i, ok := s.index.devices[id]
		if !ok || v != s.Serial || s.Devices[i].Catalog == v {
			delete(n.receipts, id)
			continue
		}
		req.Received = append(req.Received, id)
		if len(req.Received) == 400 {
			break
		}
	}
}
