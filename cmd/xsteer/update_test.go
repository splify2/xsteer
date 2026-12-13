package main

import (
	"github.com/splify2/xsteer/conf"
	"testing"
)

func TestCredentialLines(t *testing.T) {
	c := &conf.Conf{SignedNodes: []byte("XSN4")}
	c.Trust.Root[0] = 42
	c.Trust.Chain = []byte{1, 2, 3}
	prefix := "[Interface]\r\n# Certificate = оставить\r\nPrivateKey = local\r\n"
	src := prefix + "# XNodes64 QUJD\r\n providerROOT= old\t # ключ\r\nCertificate=1234\n"
	want := prefix + "# XNodes64 WFNONA==\r\n providerROOT= " + conf.KeyEncode(c.Trust.Root) + "\t # ключ\r\nCertificate=010203\n"
	if got := string(credentialLines([]byte(src), c)); got != want {
		t.Fatalf("%q", got)
	}
}
