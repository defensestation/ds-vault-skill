package fixtures

import (
	"crypto/ecdh"
	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"golang.org/x/crypto/argon2"
)

type device struct {
	id, spk, kpk b
	ssk          *mldsa87.PrivateKey
	kseed        b // ML-KEM seed(64) and X25519 private key(32)
	sseed        b // ML-DSA seed(32)
}

func newDevice(name string) device {
	var s [32]byte
	copy(s[:], fake(name+" signing", 32))
	pk, sk := mldsa87.NewKeyFromSeed(&s)
	ks, xs := fake(name+" kem", 64), fake(name+" x25519", 32)
	kp, _ := mlkem1024.NewKeyFromSeed(ks)
	kb := make(b, mlkem1024.PublicKeySize)
	kp.Pack(kb)
	kb = cat(kb, must(ecdh.X25519().NewPrivateKey(xs)).PublicKey().Bytes())
	return device{hash("device", cat(pk.Bytes(), kb))[:32], pk.Bytes(), kb, sk, cat(ks, xs), s[:]}
}
func (d device) sign(purpose string, msg b) b {
	sig := make(b, mldsa87.SignatureSize)
	if err := mldsa87.SignTo(d.ssk, msg, b(domain+purpose), false, sig); err != nil {
		panic(err)
	}
	return sig
}

// ML-KEM-1024 and X25519 together. The secret needs both results, and it is
// tied to the whole message and the whole recipient key.
func encapsulate(to device, name string) (secret, kem b) {
	var pk mlkem1024.PublicKey
	if err := pk.Unpack(to.kpk[:mlkem1024.PublicKeySize]); err != nil {
		panic(err)
	}
	ct, first := make(b, mlkem1024.CiphertextSize), make(b, 32)
	pk.EncapsulateTo(ct, first, fake(name, 32))
	once := must(ecdh.X25519().NewPrivateKey(fake(name+" x25519", 32)))
	second := must(once.ECDH(must(ecdh.X25519().NewPublicKey(to.kpk[mlkem1024.PublicKeySize:]))))
	kem = cat(ct, once.PublicKey().Bytes())
	return combine(first, second, kem, to.kpk), kem
}
func combine(first, second, kem, key b) b {
	return kdf(cat(first, second), "hybrid", digest(cat(kem, key)), 32)
}
func unlockBox(method byte, vault, dev, target, salt b, mem, passes, lanes uint32, password string, secret, value b) b {
	prefix := cat(b("VLTU"), b{1, method, 1, 0}, vault, dev, target, salt, u32(mem), u32(passes), u32(lanes))
	key := secret
	if method == 1 {
		key = cat(argon2.IDKey(b(password), salt, passes, mem, uint8(lanes), 32), secret)
	}
	return cat(prefix, seal(key, "unlock", salt, prefix, value))
}
