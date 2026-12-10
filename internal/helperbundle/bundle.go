// Package helperbundle defines signed, versioned APT helper installation bundles.
package helperbundle

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
)

const (
	InstallerPath = "/usr/libexec/serverupdateops-apt-helper-installer"
	TrustPath     = "/etc/serverupdateops/apt-helper-signing.pem"
	MaxBinary     = 8 << 20
	MaxJSON       = (MaxBinary+2)/3*4 + 4096
)

var ErrBundle = errors.New("invalid APT helper bundle")

type Bundle struct {
	Version      int    `json:"version"`
	Sequence     uint64 `json:"sequence"`
	Architecture string `json:"architecture"`
	Digest       string `json:"sha256"`
	Signature    []byte `json:"signature"`
	Binary       []byte `json:"binary"`
}

type Result struct {
	Sequence uint64 `json:"sequence"`
	Digest   string `json:"sha256"`
}

func (b Bundle) signingBytes() []byte {
	return fmt.Appendf(nil, "ServerUpdateOps APT helper bundle v1\n%d\n%s\n%s\n", b.Sequence, b.Architecture, b.Digest)
}

func (b Bundle) Valid() bool {
	return b.Version == 1 && b.Sequence > 0 && b.Sequence <= (1<<53)-1 &&
		(b.Architecture == "amd64" || b.Architecture == "arm64") &&
		len(b.Signature) == ed25519.SignatureSize && len(b.Binary) > 0 &&
		len(b.Binary) <= MaxBinary && b.Digest == digest(b.Binary)
}

func (b Bundle) Verify(public ed25519.PublicKey) bool {
	return b.Valid() && len(public) == ed25519.PublicKeySize && ed25519.Verify(public, b.signingBytes(), b.Signature)
}

func Sign(private ed25519.PrivateKey, binary []byte, arch string, seq uint64) (Bundle, error) {
	if len(private) != ed25519.PrivateKeySize {
		return Bundle{}, ErrBundle
	}
	b := Bundle{Version: 1, Sequence: seq, Architecture: arch, Digest: digest(binary), Binary: binary}
	b.Signature = ed25519.Sign(private, b.signingBytes())
	if !b.Valid() {
		return Bundle{}, ErrBundle
	}
	return b, nil
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func PublicKey(data []byte) (ed25519.PublicKey, error) {
	block, rest := pem.Decode(data)
	if block == nil || len(rest) != 0 || block.Type != "PUBLIC KEY" {
		return nil, ErrBundle
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	public, ok := key.(ed25519.PublicKey)
	if err != nil || !ok {
		return nil, ErrBundle
	}
	return public, nil
}

func PrivateKey(data []byte) (ed25519.PrivateKey, error) {
	block, rest := pem.Decode(data)
	if block == nil || len(rest) != 0 || block.Type != "PRIVATE KEY" {
		return nil, ErrBundle
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	private, ok := key.(ed25519.PrivateKey)
	if err != nil || !ok {
		return nil, ErrBundle
	}
	return private, nil
}

func Decode(r io.Reader) (Bundle, error) {
	reader := &io.LimitedReader{R: r, N: MaxJSON + 1}
	dec := json.NewDecoder(reader)
	dec.DisallowUnknownFields()
	var b Bundle
	if dec.Decode(&b) != nil || dec.Decode(new(any)) != io.EOF || reader.N == 0 || !b.Valid() {
		return Bundle{}, ErrBundle
	}
	return b, nil
}
