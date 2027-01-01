package fixtures

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"sort"
)

const domain = "vaults/cloud/1/"

type (
	b = []byte
	a = []any
	m = map[uint64]any
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// Deterministic CBOR for the allowed types only.
func head(major byte, n uint64) b {
	switch {
	case n < 24:
		return b{major<<5 | byte(n)}
	case n < 1<<8:
		return b{major<<5 | 24, byte(n)}
	case n < 1<<16:
		return binary.BigEndian.AppendUint16(b{major<<5 | 25}, uint16(n))
	case n < 1<<32:
		return binary.BigEndian.AppendUint32(b{major<<5 | 26}, uint32(n))
	}
	return binary.BigEndian.AppendUint64(b{major<<5 | 27}, n)
}
func enc(v any) b {
	switch v := v.(type) {
	case int:
		return head(0, uint64(v))
	case uint64:
		return head(0, v)
	case b:
		return append(head(2, uint64(len(v))), v...)
	case string:
		return append(head(3, uint64(len(v))), v...)
	case bool:
		if v {
			return b{0xf5}
		}
		return b{0xf4}
	case a:
		out := head(4, uint64(len(v)))
		for _, x := range v {
			out = append(out, enc(x)...)
		}
		return out
	case m:
		keys := []uint64{}
		for k := range v {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
		out := head(5, uint64(len(v)))
		for _, k := range keys {
			out = append(append(out, head(0, k)...), enc(v[k])...)
		}
		return out
	}
	panic(fmt.Sprintf("type %T", v))
}

func cat(xs ...b) b        { return bytes.Join(xs, nil) }
func u32(n uint32) b       { return binary.BigEndian.AppendUint32(nil, n) }
func u64(n uint64) b       { return binary.BigEndian.AppendUint64(nil, n) }
func digest(x b) b         { d := sha512.Sum384(x); return d[:] }
func info(l string, x b) b { return cat(b(domain+l), b{0}, x) }
func hash(l string, x b) b { return digest(info(l, x)) }
func kdf(key b, label string, ctx b, n int) b {
	return must(hkdf.Key(sha512.New384, key, nil, string(info(label, ctx)), n))
}
func seal(key b, label string, salt, aad, plain b) b {
	k := kdf(key, label, digest(cat(u32(uint32(len(salt))), salt, aad)), 44)
	return must(cipher.NewGCM(must(aes.NewCipher(k[:32])))).Seal(nil, k[32:], plain, aad)
}

// Public, predictable stand-in for random bytes.
func fake(name string, n int) b {
	return must(hkdf.Key(sha512.New384, b("public synthetic test data"), nil, name, n))
}
