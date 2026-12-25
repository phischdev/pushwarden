// Package testpasskey ist ein Software-Passkey (P-256) nur für Tests.
package testpasskey

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"
)

const (
	flagUP = 0x01
	flagUV = 0x04
	flagBE = 0x08
	flagBS = 0x10
	flagAT = 0x40
)

type Key struct {
	ID []byte
	// User setzt Create; ist es gesetzt, meldet Assert es wie ein auffindbarer Passkey.
	User []byte
	priv *ecdsa.PrivateKey
}

// Opts verfälscht eine Antwort gezielt. Leere Felder bedeuten: wie ein echter Browser.
type Opts struct {
	Origin    string
	RPID      string
	Challenge []byte
	NoUV      bool
	Count     uint32
	CrossSite bool
}

func New(t testing.TB) *Key {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	rand.Read(id)
	return &Key{ID: id, priv: priv}
}

func (k *Key) cose(t testing.TB) []byte {
	t.Helper()
	pub, err := k.priv.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	cose, err := webauthncbor.Marshal(webauthncose.EC2PublicKeyData{
		PublicKeyData: webauthncose.PublicKeyData{
			KeyType:   int64(webauthncose.EllipticKey),
			Algorithm: int64(webauthncose.AlgES256),
		},
		Curve:  int64(webauthncose.P256),
		XCoord: pub[1:33],
		YCoord: pub[33:],
	})
	if err != nil {
		t.Fatal(err)
	}
	return cose
}

// Credential ist der gespeicherte Teil, Flags wie bei einem iCloud-Passkey.
func (k *Key) Credential(t testing.TB) webauthn.Credential {
	t.Helper()
	return webauthn.Credential{
		ID: k.ID, PublicKey: k.cose(t),
		Flags: webauthn.NewCredentialFlags(flagUP | flagUV | flagBE | flagBS),
	}
}

// Create beantwortet eine Registrierung so, wie der Browser sie an den Server schickt.
func (k *Key) Create(t testing.TB, cc *protocol.CredentialCreation, o Opts) *http.Request {
	t.Helper()
	rp := cc.Response.RelyingParty.ID
	if o.Origin == "" {
		o.Origin = "https://" + rp
	}
	if o.RPID == "" {
		o.RPID = rp
	}
	if o.Challenge == nil {
		o.Challenge = cc.Response.Challenge
	}
	b64 := base64.RawURLEncoding.EncodeToString
	user, _ := cc.Response.User.ID.(string)
	var err error
	if k.User, err = base64.RawURLEncoding.DecodeString(user); err != nil || len(k.User) == 0 {
		t.Fatalf("Benutzer-ID: %v %v", cc.Response.User.ID, err)
	}
	client, _ := json.Marshal(map[string]any{
		"type": "webauthn.create", "challenge": b64(o.Challenge), "origin": o.Origin, "crossOrigin": o.CrossSite,
	})
	flags := byte(flagUP | flagUV | flagBE | flagBS | flagAT)
	if o.NoUV {
		flags &^= flagUV
	}
	h := sha256.Sum256([]byte(o.RPID))
	auth := append(h[:], flags)
	auth = binary.BigEndian.AppendUint32(auth, o.Count)
	auth = append(auth, make([]byte, 16)...) // AAGUID
	auth = binary.BigEndian.AppendUint16(auth, uint16(len(k.ID)))
	auth = append(append(auth, k.ID...), k.cose(t)...)
	att, err := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": auth})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{
		"id": b64(k.ID), "rawId": b64(k.ID), "type": "public-key",
		"response": map[string]any{"clientDataJSON": b64(client), "attestationObject": b64(att)},
	})
	return httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
}

// Assert beantwortet eine Abfrage so, wie der Browser sie an den Server schickt.
func (k *Key) Assert(t testing.TB, ca *protocol.CredentialAssertion, o Opts) *http.Request {
	t.Helper()
	if o.Origin == "" {
		o.Origin = "https://" + ca.Response.RelyingPartyID
	}
	if o.RPID == "" {
		o.RPID = ca.Response.RelyingPartyID
	}
	if o.Challenge == nil {
		o.Challenge = ca.Response.Challenge
	}
	b64 := base64.RawURLEncoding.EncodeToString
	client, _ := json.Marshal(map[string]any{
		"type": "webauthn.get", "challenge": b64(o.Challenge), "origin": o.Origin, "crossOrigin": o.CrossSite,
	})
	flags := byte(flagUP | flagUV | flagBE | flagBS)
	if o.NoUV {
		flags &^= flagUV
	}
	rp := sha256.Sum256([]byte(o.RPID))
	auth := append(append([]byte{}, rp[:]...), flags)
	auth = binary.BigEndian.AppendUint32(auth, o.Count)
	ch := sha256.Sum256(client)
	sum := sha256.Sum256(append(append([]byte{}, auth...), ch[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, k.priv, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	resp := map[string]any{"clientDataJSON": b64(client), "authenticatorData": b64(auth), "signature": b64(sig)}
	if k.User != nil {
		resp["userHandle"] = b64(k.User)
	}
	body, _ := json.Marshal(map[string]any{
		"id": b64(k.ID), "rawId": b64(k.ID), "type": "public-key", "response": resp,
	})
	return httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
}
