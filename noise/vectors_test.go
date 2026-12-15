package noise

import (
	"bytes"
	"crypto/mlkem"
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/splify2/xsteer/internal/qos"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/wire"
)

func TestReplayVectors(t *testing.T) {
	b, e := os.ReadFile("../testvectors/replay.json")
	if e != nil {
		t.Fatal(e)
	}
	var rows [][2]json.RawMessage
	if e = json.Unmarshal(b, &rows); e != nil || len(rows) == 0 {
		t.Fatal(e)
	}
	var w replayWindow
	for i, row := range rows {
		var n uint64
		var ok bool
		if json.Unmarshal(row[0], &n) != nil || json.Unmarshal(row[1], &ok) != nil || w.check(n) != ok {
			t.Fatal(i)
		}
		if ok {
			w.commit(n)
		}
	}
}

func TestProtocolVectors(t *testing.T) {
	for _, name := range []string{"aes128", "chacha20"} {
		t.Run(name, func(t *testing.T) { synctest.Test(t, func(t *testing.T) { checkVectors(t, name) }) })
	}
}

func checkVectors(t *testing.T, name string) {
	check := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	read := func(file string) map[string]string {
		b, e := os.ReadFile(file)
		check(e)
		var m map[string]string
		check(json.Unmarshal(b, &m))
		return m
	}
	decode := func(s string) []byte { b, e := hex.DecodeString(s); check(e); return b }
	file := "../testvectors/" + name + ".json"
	pki := read("../testvectors/pki.json")
	values := map[string]string{}
	put := func(key string, b []byte) { values[key] = hex.EncodeToString(b) }
	random := func(label string) *sha3.SHAKE {
		x := sha3.NewSHAKE256()
		x.Write([]byte(label))
		return x
	}
	if time.Now().Unix() != 946684800 {
		t.Fatal("изменилось тестовое время")
	}
	device, hub := [32]byte{11}, [32]byte{42}
	pub, e := pubOf(hub)
	check(e)
	c := HS{Provider: true, TunDatagrams: true, ClassFlag: FlagClasses}
	h := c
	defer c.Wipe()
	defer h.Wipe()
	hello, e := c.ClientHello(device, pub, "example.org", 1420, 0, name == "aes128", true, random("client-"+name))
	check(e)
	put("hello", hello)
	put("client_static", device[:])
	put("hub_static", hub[:])
	put("client_ephemeral", c.ePriv[:])
	check(h.ServerRead(hub, bytes.Clone(hello), random("server-"+name)))
	resp, ht, hr, e := h.ServerWrite(1420)
	check(e)
	defer ht.Close()
	defer hr.Close()
	put("response", resp)
	put("hub_ephemeral", h.ePriv[:])
	tx, rx, n, e := c.ClientFinish(bytes.Clone(resp))
	check(e)
	defer tx.Close()
	defer rx.Close()
	if n != len(resp) || h.h != c.h || h.ck != c.ck {
		t.Fatal("IK")
	}
	put("ik_hash", c.h[:])
	put("ik_ck", c.ck[:])
	confirm, e := c.ClientConfirm(tx)
	check(e)
	_, e = h.ServerConfirm(hr, confirm)
	check(e)
	put("client_finished", confirm)
	// Инкапсуляция вероятностная. Фиксируем шифротекст, далее используем
	// только детерминированную декапсуляцию.
	seed := bytes.Repeat([]byte{7}, mlkem.SeedSize)
	dk, e := mlkem.NewDecapsulationKey768(seed)
	check(e)
	put("mlkem_seed", seed)
	var ct []byte
	if os.Getenv("XS_UPDATE_VECTORS") == "1" {
		_, ct = dk.EncapsulationKey().Encapsulate()
	} else {
		ct = decode(read(file)["mlkem_ciphertext"])
	}
	ss, e := dk.Decapsulate(ct)
	check(e)
	put("mlkem_ciphertext", ct)
	put("mlkem_secret", ss)
	offer := append([]byte{2, 0, 0, 1}, dk.EncapsulationKey().Bytes()...)
	offer = append(offer, decode(pki["device_chain"])...)
	reply := append([]byte{2, 0, 0, 1}, ct...)
	reply = append(reply, decode(pki["hub_chain"])...)
	put("offer", offer)
	put("reply", reply)
	digest := c.mixHybrid(offer, reply, ss)
	put("digest", digest)
	put("hybrid_ck", c.ck[:])
	a, b, e := c.split()
	check(e)
	defer a.Close()
	defer b.Close()
	put("client_root", a.root[:])
	put("hub_root", b.root[:])
	put("client_iv", a.iv[:])
	put("hub_iv", b.iv[:])
	var buf bytes.Buffer
	st := wire.NewStream(&buf)
	record := func(key string, k *Keys, nonce uint64, data []byte) {
		check(sendInner(st, k, nonce, data))
		put(key, buf.Bytes())
		buf.Reset()
	}
	check(st.WriteRaw(hello))
	check(st.WriteRaw(confirm))
	buf.Reset()
	record("offer_record", tx, 1, offer)
	record("client_proof", a, 0, digest)
	pos := st.TxNext()
	st = wire.NewStream(&buf)
	record("reply_record", ht, 1, reply)
	record("hub_proof", b, 0, digest)

	var enc qos.Encoder
	var fec [][]byte
	for i, n := range []int{20, 24} {
		ip := make([]byte, n)
		copy(ip, []byte{0x45, 0, 0, byte(n), 0, byte(i), 0, 0, 64, 17, 0, 0, 10, 0, 0, 2, 10, 0, 0, 1})
		enc.Send(ip, 50, func(b []byte) { fec = append(fec, bytes.Clone(b)) })
	}
	if len(fec) != 3 {
		t.Fatal("FEC")
	}
	put("fec0", fec[0])
	put("fec1", fec[1])
	put("parity", fec[2])
	var dec qos.Decoder
	var stats qos.Counters
	var delivered [][]byte
	deliver := func(b []byte) { delivered = append(delivered, bytes.Clone(b)) }
	ch := Channel{Mask: provider.Tun, Until: 946771200}
	d, e := deriveDatagrams(a, a, ch, 1, "xsteer/2 xtun datagram")
	check(e)
	defer d.Close()
	for i, plain := range fec {
		sealed, e := d.Seal(plain)
		check(e)
		put([]string{"dg0", "dg1", "dg_parity"}[i], sealed)
		if i == 1 {
			continue
		}
		v, e := d.Open(bytes.Clone(sealed))
		check(e)
		if !dec.Receive(v, time.Now(), &stats, deliver) {
			t.Fatal("FEC")
		}
		if _, e = d.Open(sealed); e == nil {
			t.Fatal("повтор FEC")
		}
	}
	late, e := d.Open(decode(values["dg1"]))
	check(e)
	dec.Receive(late, time.Now(), &stats, deliver)
	if len(delivered) != 2 || !bytes.Equal(delivered[0], fec[0][9:]) || !bytes.Equal(delivered[1], fec[1][9:]) {
		t.Fatal("повтор после восстановления")
	}
	plain := append(make([]byte, wire.ChannelHeader), delivered[0]...)
	(wire.Frame{Service: 1, Op: 1}).Put(plain)
	put("frame", plain)
	a.EnableEpochs()
	record("first_record", a, pos, plain)
	record("epoch1_record", a, EpochBytes, plain)
	put("epoch1_root", a.root[:])
	expected, e := json.MarshalIndent(values, "", "  ")
	check(e)
	expected = append(expected, '\n')
	if os.Getenv("XS_UPDATE_VECTORS") == "1" {
		check(os.WriteFile(file, expected, 0644))
	}
	data, e := os.ReadFile(file)
	check(e)
	if !bytes.Equal(expected, data) {
		t.Fatal("изменились байты", file)
	}
}
