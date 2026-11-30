package probe

import (
	"crypto/rsa"
	"crypto/x509"
	"math/big"
	"testing"
	"time"
)

// A server can present a certificate with a huge RSA key; checking its
// signature would cost seconds per handshake. Such keys are not checked.
func TestSelfSignedSkipsHugeRSAKeys(t *testing.T) {
	n := new(big.Int).Lsh(big.NewInt(1), 16384)
	n.Sub(n, big.NewInt(1))
	c := &x509.Certificate{
		RawSubject:         []byte("same"),
		RawIssuer:          []byte("same"),
		PublicKey:          &rsa.PublicKey{N: n, E: 65537},
		SignatureAlgorithm: x509.SHA256WithRSA,
		RawTBSCertificate:  []byte("tbs"),
		Signature:          make([]byte, 2048),
	}
	start := time.Now()
	if selfSigned(c) {
		t.Error("certificate with a 16384-bit key counted as self-signed")
	}
	if d := time.Since(start); d > 100*time.Millisecond {
		t.Errorf("selfSigned took %v", d)
	}
}
