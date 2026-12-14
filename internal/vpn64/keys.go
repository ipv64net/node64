package vpn64

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/netip"

	"golang.org/x/crypto/curve25519"
)

// Schluessel im Format von WireGuard: 32 Bytes, Base64 (44 Zeichen). Erzeugt in Node64, nie ausserhalb.

// ErrKey: kein gueltiger WireGuard-Schluessel.
var ErrKey = errors.New("vpn64: invalid wireguard key")

// NewPrivateKey erzeugt einen privaten Schluessel (Curve25519, wie "wg genkey").
func NewPrivateKey() (string, error) {
	var k [32]byte
	if _, err := rand.Read(k[:]); err != nil {
		return "", err
	}
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	return base64.StdEncoding.EncodeToString(k[:]), nil
}

// PublicKey leitet den oeffentlichen Schluessel ab (wie "wg pubkey").
func PublicKey(private string) (string, error) {
	k, err := decodeKey(private)
	if err != nil {
		return "", err
	}
	pub, err := curve25519.X25519(k, curve25519.Basepoint)
	if err != nil {
		return "", ErrKey
	}
	return base64.StdEncoding.EncodeToString(pub), nil
}

// NewPSK erzeugt einen Preshared Key (wie "wg genpsk").
func NewPSK() (string, error) {
	var k [32]byte
	if _, err := rand.Read(k[:]); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(k[:]), nil
}

// ValidKey prueft die Form eines Schluessels (privat, oeffentlich oder Preshared Key).
func ValidKey(s string) bool {
	_, err := decodeKey(s)
	return err == nil
}

func decodeKey(s string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		return nil, ErrKey
	}
	return b, nil
}

// NewULA erzeugt ein zufaelliges IPv6-Praefix fuer die VPN-Netze dieser Node (RFC 4193: fd00::/8 mit 40 zufaelligen
// Bits, also ein /48). Je VPN-Server kommt daraus ein /64.
func NewULA() (netip.Prefix, error) {
	var b [16]byte
	if _, err := rand.Read(b[1:6]); err != nil {
		return netip.Prefix{}, err
	}
	b[0] = 0xfd
	return netip.PrefixFrom(netip.AddrFrom16(b), 48), nil
}
