//go:build !windows

package hub

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/internal/qos"
	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/route"
	"github.com/splify2/xsteer/service"
	"github.com/splify2/xsteer/transport"
	"github.com/splify2/xsteer/tun"
	"github.com/splify2/xsteer/wire"
	"github.com/splify2/xsteer/xlink"
)

// Второй адрес в пачке не принадлежит пиру. Только первый пакет
// должен дойти до интерфейса после проверки в worker.route.
type captureIP struct {
	tun.Device
	packets [][]byte
}

func (d *captureIP) Write(b []byte) (int, error) {
	d.packets = append(d.packets, bytes.Clone(b))
	return len(b), nil
}
func (d *captureIP) Flush() error { return nil }
func interopPacket() []byte {
	return []byte{0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0x66, 0x35, 10, 77, 0, 1, 10, 77, 0, 2, 4, 0, 4, 1, 0, 8, 0, 0}
}

type identity struct {
	priv, pub [32]byte
	trust     provider.Trust
}

func identities(t *testing.T, expired byte) (identity, identity) {
	t.Helper()
	now := uint64(time.Now().Unix())
	root, rk, _ := ed25519.GenerateKey(rand.Reader)
	next, nk, _ := ed25519.GenerateKey(rand.Reader)
	mid, mk, _ := ed25519.GenerateKey(rand.Reader)
	sign := func(role byte, key [32]byte, k ed25519.PrivateKey) []byte {
		end := now + 3600
		if expired == role {
			end = now - 1
		}
		b, e := (provider.Cert{Role: role, Key: key, Rights: 31, Start: now - 10, End: end}).Sign(k)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	makeID := func(role byte) identity {
		key, e := ecdh.X25519().GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		pub := [32]byte(key.PublicKey().Bytes())
		chain := append(sign(provider.Cross, [32]byte(next), rk), sign(provider.Intermediate, [32]byte(mid), nk)...)
		chain = append(chain, sign(role, pub, mk)...)
		return identity{[32]byte(key.Bytes()), pub, provider.Trust{Root: [32]byte(root), Chain: chain}}
	}
	return makeID(provider.Hub), makeID(provider.Device)
}

// Экспорт C ещё не содержит полей внешнего TLS. Совместимость включаем
// только при импорте на стенде, а не для обычных профилей xsteer 2.
func readLegacyOutput(path string) (*conf.Conf, *conf.Secrets, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Contains(b, []byte("TLSMode = legacy")) {
		b = bytes.Replace(b, []byte("[Interface]"), []byte("[Interface]\nTLSMode = legacy"), 1)
	}
	return conf.Parse(b, conf.RoleSpoke)
}

func namedPair(t *testing.T, h, d *identity, wrong bool, zone string) string {
	t.Helper()
	root, sk, _ := ed25519.GenerateKey(rand.Reader)
	mid, ik, _ := ed25519.GenerateKey(rand.Reader)
	now := uint64(time.Now().Unix())
	p := provider.Cert{Role: provider.Intermediate, Key: [32]byte(mid), Rights: 31, Start: now - 5, End: now + 600, Name: "test"}
	prefix, err := p.Sign(sk)
	if err != nil {
		t.Fatal(err)
	}
	name := "aa.test.xst"
	for _, peer := range []*identity{h, d} {
		c := provider.Cert{Role: provider.Device, Key: peer.pub, Rights: 31, Start: now - 5, End: now + 600}
		if peer == h {
			c.Role = provider.Hub
			c.Name = name
		}
		chain, err := c.Issue(ik, prefix)
		if err != nil {
			t.Fatal(err)
		}
		peer.trust = provider.Trust{Root: [32]byte(root), Chain: chain}
	}
	if wrong {
		name = "ab.test.xst"
	}
	d.trust.Names = map[[32]byte]string{h.pub: name}
	list := xlink.Directory{Start: now - 5, End: now + 600, Nodes: []xlink.Node{{Key: h.pub, Name: name, IPv4: [4]byte{10, 0, 0, 7}, IPv6: [16]byte{0xfd, 1}, Tunnel: [4]byte{10, 77, 0, 1}, Addr: netip.MustParseAddrPort("127.0.0.1:12345"), Modes: 3}}}
	raw, err := list.Sign(sk)
	if err != nil {
		t.Fatal(err)
	}
	if zone != "" {
		if err := os.WriteFile(zone+"/nodes.xsn", raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return "# XNodes64 " + base64.StdEncoding.EncodeToString(raw) + "\nEndpoint = " + name + "\n"
}

func TestInterop(t *testing.T) {
	bin := os.Getenv("XSTEER_C")
	if bin == "" {
		t.Skip("запускается tests/xsinterop.sh из steer")
	}
	for _, proto := range []string{"tcp", "quic"} {
		for _, side := range []string{"hub", "client"} {
			for _, fault := range []string{"ok", "named", "wrongname", "meter", "probe", "dns", "loss", "link", "list", "pending", "down", "foreign", "revoke", "intermediate", "expired"} {
				if fault == "loss" && proto == "tcp" {
					continue
				}
				if proto == "quic" && fault != "named" && fault != "wrongname" && fault != "meter" && fault != "probe" && fault != "loss" && fault != "ok" && fault != "down" && fault != "link" && fault != "list" && fault != "dns" {
					continue
				}
				t.Run(proto+"/"+side+"/"+fault, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
					defer cancel()
					var expired byte
					if fault == "expired" {
						expired = provider.Hub
						if side == "client" {
							expired = provider.Device
						}
					}
					h, d := identities(t, expired)
					endpoint := "Endpoint = 127.0.0.1:12345\n"
					zone := ""
					if fault == "dns" {
						zone = t.TempDir()
					}
					if fault == "named" || fault == "wrongname" || zone != "" {
						endpoint = namedPair(t, &h, &d, fault == "wrongname", zone)
					}
					local, remote := h, d
					if side == "client" {
						local, remote = d, h
					}
					ch := noise.Channel{Mask: provider.Tun}
					var dir string
					var id [32]byte
					var args []string
					var data []byte
					output := t.TempDir() + "/output"
					if fault == "meter" || fault == "probe" {
						args = []string{fault, output}
						ch.Mode = noise.PathMode
					}
					if fault == "link" || fault == "pending" || fault == "down" {
						dir = t.TempDir()
						args = []string{fault, output}
						if fault == "down" {
							ch = noise.Channel{Mask: provider.Down, Mode: 2}
							data = bytes.Repeat([]byte("xsteer"), 54011)
							if e := os.WriteFile(dir+"/data", data, 0600); e != nil {
								t.Fatal(e)
							}
							var e error
							id, e = service.Publish(dir, dir+"/data")
							if e != nil {
								t.Fatal(e)
							}
							args[0] = fmt.Sprintf("%x", id)
							if e = os.WriteFile(output+".part", data[:9357], 0600); e != nil {
								t.Fatal(e)
							}
						} else {
							ch = noise.Channel{Mask: provider.Link, Mode: 1}
							if fault == "link" {
								if e := os.WriteFile(fmt.Sprintf("%s/%x.request", dir, d.pub), []byte(conf.KeyEncode(d.pub)), 0600); e != nil {
									t.Fatal(e)
								}
								if e := service.Approve(dir, d.pub, d.trust.Chain, "10.77.0.7/24"); e != nil {
									t.Fatal(e)
								}
							}
						}
					}
					revoked := [32]byte{18, 7}
					if fault == "list" {
						dir = t.TempDir()
						args = []string{fault, output}
						ch = noise.Channel{Mask: provider.Link}
						remote.trust.Revoked = [][32]byte{revoked}
					}
					lossPort := 0
					if fault == "loss" {
						ch = noise.Channel{Mask: provider.Lossless}
						args = []string{"loss", output}
						if side == "client" {
							l, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
							if e != nil {
								t.Fatal(e)
							}
							defer l.Close()
							lossPort = l.LocalAddr().(*net.UDPAddr).Port
							go func() {
								var b [1200]byte
								n, addr, e := l.ReadFromUDP(b[:])
								if e == nil {
									l.WriteToUDP(b[:n], addr)
								}
							}()
						}
					}
					resolverPort := 0
					if fault == "dns" {
						ch = noise.Channel{Mask: provider.DNS}
						args = []string{"dns", output}
						l, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
						if err != nil {
							t.Fatal(err)
						}
						defer l.Close()
						resolverPort = l.LocalAddr().(*net.UDPAddr).Port
						go func() {
							var b [4096]byte
							n, addr, e := l.ReadFromUDP(b[:])
							if e != nil || n != 19 {
								return
							}
							b[2] = 0x81
							b[3] = 0x80
							b[7] = 1
							l.WriteToUDP(append(b[:n], 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4, 127, 0, 0, 7), addr)
						}()
					}
					cfg := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.77.0.2/24\nProviderRoot = %s\nCertificate = %x\n", conf.KeyEncode(local.priv), conf.KeyEncode(local.trust.Root), local.trust.Chain)
					switch fault {
					case "list":
						if side == "hub" {
							cfg += "Revoked = " + conf.KeyEncode(revoked) + "\n"
						}
					case "foreign":
						otherH, otherD := identities(t, 0)
						remote = otherD
						if side == "client" {
							remote = otherH
						}
					case "revoke":
						cfg += "Revoked = " + conf.KeyEncode(remote.pub) + "\n"
					case "intermediate":
						cfg += "Revoked = " + conf.KeyEncode([32]byte(remote.trust.Chain[160:])) + "\n"
					}
					if side == "hub" {
						cfg += "ListenPort = 12345\n"
						if resolverPort != 0 {
							cfg += fmt.Sprintf("ResolverPort = %d\nServiceDir = %s\n", resolverPort, zone)
						}
						if dir != "" {
							cfg += "ServiceDir = " + dir + "\n"
						}
					}
					cfg += "[Peer]\nPublicKey = " + conf.KeyEncode(remote.pub) + "\nAllowedIPs = 10.77.0.1/32\n"
					if side == "client" {
						cfg += endpoint
					}
					path := t.TempDir() + "/test.conf"
					if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
						t.Fatal(err)
					}
					var accept func() (net.Conn, error)
					port := 0
					if side == "client" {
						if proto == "tcp" {
							l, e := net.Listen("tcp4", "127.0.0.1:0")
							if e != nil {
								t.Fatal(e)
							}
							defer l.Close()
							port = l.Addr().(*net.TCPAddr).Port
							accept = l.Accept
						} else {
							l, e := transport.Listen("127.0.0.1:0", 0)
							if e != nil {
								t.Fatal(e)
							}
							defer l.Close()
							port = l.Addr().(*net.UDPAddr).Port
							accept = func() (net.Conn, error) {
								fn, e := l.Accept(ctx)
								if e != nil {
									return nil, e
								}
								return fn(ctx)
							}
						}
					}
					cmd := exec.CommandContext(ctx, bin, append([]string{side, proto, fmt.Sprint(port), path}, args...)...)
					out, _ := cmd.StdoutPipe()
					cmd.Stderr = os.Stderr
					if e := cmd.Start(); e != nil {
						t.Fatal(e)
					}
					var runErr error
					if side == "hub" {
						if _, e := fmt.Fscan(bufio.NewReader(out), &port); e != nil {
							t.Fatal(e)
						}
						addr := fmt.Sprintf("127.0.0.1:%d", port)
						if fault == "probe" {
							dial := xlink.Dialer{Priv: d.priv, Trust: d.trust, Exit: h.pub, SNI: "localhost"}
							q, r, err := dial.Probe(ctx, xlink.Path{Addr: netip.MustParseAddrPort(addr), Key: h.pub, Transport: map[string]byte{"tcp": 1, "quic": 2}[proto]}, false, xlink.Report{Rate: 8000})
							if err != nil || r.CPU == 0 || q.Rate == 0 || q.RTT == 0 {
								t.Fatal(q, r, err)
							}
							if e := cmd.Wait(); e != nil {
								t.Fatal(e)
							}
							return
						}
						var nc net.Conn
						var e error
						if proto == "tcp" {
							nc, e = net.Dial("tcp", addr)
						} else {
							nc, e = transport.Dial(ctx, addr, nil, 0)
						}
						if e != nil {
							t.Fatal(e)
						}
						s, e := noise.Connect(nc, remote.priv, local.pub, "localhost", remote.trust, ch)
						if e == nil {
							defer s.Close()
							nc.SetDeadline(time.Now().Add(4 * time.Second))
							if fault == "meter" {
								report := xlink.Report{Capacity: xlink.Capacity{CPU: 90000}, Rate: 8000, Class: xlink.Plateau, Confidence: 95}
								if e = s.Tx.WriteLink(s.S, xlink.ReportOp, 1, append(report.Encode(), 0, 0, 0, 0, 0, 0, 0, 7)); e != nil {
									t.Fatal(e)
								}
								s.Service = 2
								f, b, err := s.Read()
								r, ok := xlink.Decode(b)
								if err != nil || !ok || f.Op != xlink.ReplyOp || r.CPU == 0 || r.Received == 0 {
									t.Fatal(r, f, err)
								}
							} else if fault == "loss" {
								dg := nc.(noise.DatagramConn)
								keys, err := s.Datagrams()
								if err != nil {
									t.Fatal(err)
								}
								defer keys.Close()
								b, err := keys.Seal([]byte("test"))
								if err != nil {
									t.Fatal(err)
								}
								if err = dg.SendDatagram(b); err != nil {
									t.Fatal(err)
								}
								b, err = dg.ReceiveDatagram(ctx)
								if err != nil {
									t.Fatal(err)
								}
								data, err := keys.Open(b)
								if err != nil || string(data) != "test" {
									t.Fatal("неверная датаграмма", err)
								}
							} else if fault == "dns" {
								q := []byte{12, 34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 0, 0, 1, 0, 1}
								reply, err := service.Query(s, q)
								if err != nil || len(reply) != 35 || reply[34] != 7 {
									t.Fatal("ответ xdns", err)
								}
								zoneQ := append(q[:12:12], []byte("\x02aa\x04test\x03xst\x00\x00\x01\x00\x01")...)
								reply, err = service.Query(s, zoneQ)
								if err != nil || len(reply) != len(zoneQ)+32 || reply[7] != 2 || !bytes.Equal(reply[len(reply)-4:], []byte{10, 77, 0, 1}) {
									t.Fatal("A xst", err)
								}
								zoneQ[len(zoneQ)-3] = 28
								reply, err = service.Query(s, zoneQ)
								if err != nil || len(reply) != len(zoneQ)+28 || reply[7] != 1 || reply[len(reply)-16] != 0xfd {
									t.Fatal("AAAA xst", err)
								}
								zoneQ[13] = 'z'
								reply, err = service.Query(s, zoneQ)
								if err != nil || reply[3] != 3 || reply[7] != 0 {
									t.Fatal("NXDOMAIN xst", err)
								}
							} else if fault == "down" {
								e = service.Download(s, id, output)
							} else if fault == "list" {
								keys, err := service.Revocations(s, d.trust)
								if err != nil || len(keys) != 1 || keys[0] != revoked {
									t.Fatal("неверный список", keys, err)
								}
							} else if ch.Mode == 1 {
								var chain []byte
								var addr string
								chain, addr, e = service.Enroll(s, d.trust, d.pub, uint64(time.Now().Unix()))
								if fault == "pending" && errors.Is(e, service.Pending) {
									e = nil
								} else if !bytes.Equal(chain, d.trust.Chain) || addr != "10.77.0.7/24" {
									t.Fatal("неверный ответ xlink", e)
								}
							} else {
								b := make([]byte, 128)
								other := interopPacket()
								other[11], other[15] = 0x33, 3
								// Пачку формирует та же очередь, что и при работе xtun.
								q := qos.NewQueue()
								if !q.Push(interopPacket(), qos.Decision{}) || !q.Push(other, qos.Decision{}) {
									t.Fatal("переполнена очередь")
								}
								once := errors.New("пачка отправлена")
								err := q.Run(ctx, new(qos.Counters), func(first *qos.Packet) error {
									row, n, count, _ := q.StreamRecord(first, make([]byte, wire.HdrRoom+wire.MaxRecord), true)
									if count != 2 {
										return errors.New("не собралась пачка")
									}
									if err := s.Tx.WriteTun(s.S, row, n); err != nil {
										return err
									}
									return once
								}, func() { t.Fatal("потерян кадр") })
								if err != once {
									t.Fatal(err)
								}
								wire.ProbeBuild(b, len(b))
								if e = s.Write(1, 0, b); e == nil {
									f, p, er := s.Read()
									e = er
									if e == nil && (f.Op != 1 || f.ID != 0 || wire.PackSize(p) != 128) {
										t.Fatal("неверное эхо")
									}
								}
							}
						}
						runErr = e
						nc.Close()
					} else {
						nc, e := accept()
						if e != nil {
							t.Fatal(e)
						}
						hub := Hub{opt: Options{Conf: &conf.Conf{Provider: true, ServiceDir: zone, ResolverPort: resolverPort, LosslessPort: lossPort, Trust: remote.trust, Peers: []conf.Peer{{Pub: local.pub}}}, Sec: &conf.Secrets{Priv: remote.priv, HasPriv: true}}}
						if dir != "" {
							hub.opt.Conf.ServiceDir = dir
							hub.opt.Conf.Peers = nil
						}
						dev := &captureIP{}
						if fault == "ok" || fault == "named" {
							peers := hub.opt.Conf.Peers
							peers[0].Allowed = []conf.Allowed{{Net: 0x0a4d0001, Mask: 0xffffffff, Plen: 32}}
							hub.router = route.NewRouter(peers)
							hub.dev = []tun.Device{dev}
						}
						go func() { <-ctx.Done(); nc.Close() }()
						hub.streamConn(ctx, nc)
						if fault == "meter" {
							r := hub.paths.book.Snapshot()[xlink.ID{Key: local.pub}]
							if r.Class != xlink.Plateau || r.Rate != 8000 || r.CPU != 90000 {
								t.Fatal("не принят отчёт", r)
							}
						}
						if (fault == "ok" || fault == "named") && (len(dev.packets) != 1 || !bytes.Equal(dev.packets[0], interopPacket()) || hub.stats.dropped.Load() != 1) {
							t.Fatalf("xtun, получено %x, отброшено %d", dev.packets, hub.stats.dropped.Load())
						}
					}
					e := cmd.Wait()
					if fault == "down" {
						got, err := os.ReadFile(output)
						if err != nil || !bytes.Equal(got, data) {
							t.Fatal("файл не совпал", err, runErr)
						}
					}
					if fault == "list" && side == "client" {
						got, _, err := readLegacyOutput(output)
						if err != nil || len(got.Trust.Revoked) != 1 || got.Trust.Revoked[0] != revoked {
							t.Fatal("список не обновлён", err)
						}
					}
					if fault == "link" && side == "client" {
						got, _, err := readLegacyOutput(output)
						if err != nil || !bytes.Equal(got.Trust.Chain, d.trust.Chain) || got.Addr != 0x0a4d0007 {
							t.Fatal("настройки не совпали", err)
						}
					}
					if fault == "pending" {
						b, err := os.ReadFile(fmt.Sprintf("%s/%x.request", dir, d.pub))
						if err != nil || string(b) != conf.KeyEncode(d.pub)+"\n" {
							t.Fatal("заявка не дошла", err)
						}
					}
					ok := fault == "ok" || fault == "named" || fault == "meter" || fault == "probe" || dir != "" || fault == "dns" || fault == "loss"
					if ctx.Err() != nil || ok && (e != nil || runErr != nil) || !ok && e == nil {
						t.Fatalf("C %v Go %v срок %v", e, runErr, ctx.Err())
					}
				})
			}
		}
	}
}
