package xlink

import (
	"github.com/splify2/xsteer/provider"
)

const UpdateOp = 14
const UpdateMax = 3 << 20

func EncodeUpdate(cross, chain, nodes, revoked []byte) []byte {
	b := []byte("XSU2")
	for _, p := range [][]byte{cross, chain, nodes} {
		b = be.AppendUint16(b, uint16(len(p)))
		b = append(b, p...)
	}
	return append(b, revoked...)
}
func DecodeUpdate(b []byte) (cross, chain, nodes, revoked []byte, err error) {
	err = provider.ErrCert
	if len(b) < 10 || len(b) > UpdateMax || string(b[:4]) != "XSU2" {
		return
	}
	b = b[4:]
	for _, p := range []*[]byte{&cross, &chain, &nodes} {
		if len(b) < 2 {
			return
		}
		n := int(be.Uint16(b))
		b = b[2:]
		if len(b) < n {
			return
		}
		*p = b[:n:n]
		b = b[n:]
	}
	if len(b) == 0 || len(cross) > provider.Size+247 || len(chain) > provider.MaxChain || len(nodes) > DirectoryMax {
		return
	}
	return cross, chain, nodes, b, nil
}
