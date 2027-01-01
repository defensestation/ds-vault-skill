package fixtures

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"strings"
)

// A website's passkey: its stored private key and a way to sign with it.
type passkey struct {
	pkcs8 b
	cose  b // public key for the website
	sign  func(b) b
}

func ecPasskey(name string, curve elliptic.Curve, size int) passkey {
	k := must(ecdsa.ParseRawPrivateKey(curve, fake(name, size)))
	pub := must(k.PublicKey.Bytes()) // 0x04, x, y
	cose := cat(b{0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21}, enc(pub[1:1+size]), b{0x22}, enc(pub[1+size:]))
	return passkey{must(x509.MarshalPKCS8PrivateKey(k)), cose, func(x b) b {
		d := sha256.Sum256(x)
		return must(k.Sign(nil, d[:], crypto.SHA256)) // no random source: RFC 6979
	}}
}
func edPasskey(name string) passkey {
	k := ed25519.NewKeyFromSeed(fake(name, 32))
	cose := cat(b{0xa4, 1, 1, 3, 0x27, 0x20, 6, 0x21}, enc(b(k.Public().(ed25519.PublicKey))))
	return passkey{must(x509.MarshalPKCS8PrivateKey(k)), cose, func(x b) b { return ed25519.Sign(k, x) }}
}
func mlPasskey(name string) passkey {
	var seed [32]byte
	copy(seed[:], fake(name, 32))
	pk, k := mldsa65.NewKeyFromSeed(&seed)
	// RFC 9881, seed only.
	der := cat(b{0x30, 0x34, 2, 1, 0, 0x30, 0x0b, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 18, 4, 0x22, 0x80, 0x20}, seed[:])
	return passkey{der, cat(b{0xa3, 1, 7, 3, 0x38, 0x30, 0x20}, enc(pk.Bytes())), func(x b) b {
		sig := make(b, mldsa65.SignatureSize)
		if err := mldsa65.SignTo(k, x, nil, false, sig); err != nil {
			panic(err)
		}
		return sig
	}}
}

// The message a passkey signs, built from the site, the request and what the
// person did.
func assertion(k passkey, site, origin string, challenge b, verified, saved bool) map[string]any {
	client := fmt.Appendf(nil, `{"type":"webauthn.get","challenge":"%s","origin":"%s","crossOrigin":false}`,
		base64.RawURLEncoding.EncodeToString(challenge), origin)
	flags := byte(1 | 8) // present, may be synced
	if verified {
		flags |= 4
	}
	if saved {
		flags |= 16
	}
	rp, ch := sha256.Sum256(b(site)), sha256.Sum256(client)
	data := cat(rp[:], b{flags}, u32(0))
	return map[string]any{"site": site, "origin": origin, "challenge": challenge, "verified": verified, "saved": saved,
		"clientData": client, "authenticatorData": data, "signature": k.sign(cat(data, ch[:]))}
}

// A sign-in that also returns the small website data, inside the signature.
func assertionWithData(k passkey, site, origin string, challenge, small b) map[string]any {
	x := assertion(k, site, origin, challenge, true, true)
	data := bytes.Clone(x["authenticatorData"].(b))
	data[32] |= 128
	data = cat(data, b{0xa1}, enc("credBlob"), enc(small))
	ch := sha256.Sum256(x["clientData"].(b))
	x["authenticatorData"], x["signature"] = data, k.sign(cat(data, ch[:]))
	return x
}

// What a website receives about a new passkey. stored is nil if the website
// sent no small data.
func registration(k passkey, id b, site, origin string, challenge b, verified, saved bool, stored *bool) map[string]any {
	client := fmt.Appendf(nil, `{"type":"webauthn.create","challenge":"%s","origin":"%s","crossOrigin":false}`,
		base64.RawURLEncoding.EncodeToString(challenge), origin)
	flags := byte(1 | 8 | 64)
	if verified {
		flags |= 4
	}
	if saved {
		flags |= 16
	}
	var extensions b
	if stored != nil {
		flags |= 128
		extensions = cat(b{0xa1}, enc("credBlob"), enc(*stored))
	}
	rp := sha256.Sum256(b(site))
	data := cat(rp[:], b{flags}, u32(0), make(b, 16), b{byte(len(id) >> 8), byte(len(id))}, id, k.cose, extensions)
	return map[string]any{"site": site, "origin": origin, "challenge": challenge, "verified": verified, "saved": saved, "credential": id,
		"clientData": client, "attestation": cat(b{0xa3}, enc("fmt"), enc("none"), enc("attStmt"), b{0xa0}, enc("authData"), enc(data))}
}

// Text in the payment message. Only the quote and the backslash are escaped.
func quoted(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// One confirmed payment. The shop's address may be another site.
func payment(k passkey, site, origin string, challenge b, name, payee, currency, value, account, details string) map[string]any {
	p := `{"rpId":` + quoted(site) + `,"topOrigin":` + quoted(origin)
	if name != "" {
		p += `,"payeeName":` + quoted(name)
	}
	if payee != "" {
		p += `,"payeeOrigin":` + quoted(payee)
	}
	p += `,"total":{"currency":` + quoted(currency) + `,"value":` + quoted(value) + `},"instrument":{"displayName":` + quoted(account)
	if details != "" {
		p += `,"details":` + quoted(details)
	}
	client := fmt.Appendf(nil, `{"type":"payment.get","challenge":"%s","origin":"%s","crossOrigin":false,"payment":%s,"icon":""}}}`,
		base64.RawURLEncoding.EncodeToString(challenge), origin, p)
	rp, ch := sha256.Sum256(b(site)), sha256.Sum256(client)
	data := cat(rp[:], b{1 | 4 | 8 | 16}, u32(0))
	return map[string]any{"site": site, "origin": origin, "challenge": challenge, "payeeName": name, "payeeOrigin": payee, "currency": currency, "value": value,
		"account": account, "details": details, "clientData": client, "authenticatorData": data, "signature": k.sign(cat(data, ch[:]))}
}
func prf(seed b, input string) b {
	salt := sha256.Sum256(cat(b("WebAuthn PRF"), b{0}, b(input)))
	h := hmac.New(sha256.New, seed)
	h.Write(salt[:])
	return h.Sum(nil)
}
