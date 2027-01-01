package fixtures

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"sort"
)

const (
	cover = iota + 1
	book
	item
	control
	folders
	activity
	entry
	piece
	sharing
)

func header(kind byte) b { return cat(b("VLTB"), b{1, kind, 1, 0}) }
func context(kind byte, vault, object b, version uint64) b {
	return cat(header(kind), vault, object, u64(version))
}
func pad(body b, size, overhead int) b {
	out := make(b, size-overhead)
	copy(out, cat(u32(uint32(len(body))), body))
	if len(body)+4 > len(out) {
		panic("too large")
	}
	return out
}
func sizes(kind byte) (first, last, step int) {
	switch kind {
	case item:
		return 4096, 65536, 4
	case activity:
		return 16384, 16384, 2
	case book:
		return 65536, 1 << 24, 2
	case entry:
		return 32768, 1 << 20, 2
	case piece:
		return 16384, 1 << 20, 4
	}
	return 16384, 1 << 24, 2
}
func fit(kind byte, n int) int {
	first, last, step := sizes(kind)
	for s := first; s <= last; s *= step {
		if n <= s {
			return s
		}
	}
	panic("too large")
}

var store = map[string]string{}

func put(x b) b {
	d := digest(x)
	store[fmt.Sprintf("%x", d)] = base64.StdEncoding.EncodeToString(x)
	return d
}
func box(kind byte, key, vault, object b, version uint64, body b) b {
	salt, ctx := fake(fmt.Sprintf("salt %d %x %d %x", kind, object, version, digest(body)), 32), context(kind, vault, object, version)
	p := pad(body, fit(kind, len(body)+4+56), 56)
	return cat(header(kind), salt, seal(key, "box", salt, ctx, p))
}
func itemBox(wrap, data, vault, id b, version uint64, body b) b {
	salt, ctx := fake(fmt.Sprintf("salt item %x %d", id, version), 32), context(item, vault, id, version)
	p := pad(body, fit(item, len(body)+4+104), 104)
	return cat(header(item), salt, seal(wrap, "data", salt, ctx, data), seal(data, "box", salt, ctx, p))
}
func sorted(xs a) a {
	key := func(x any) b {
		switch x := x.(type) {
		case m:
			return x[1].(b)
		case a:
			return x[0].(b)
		}
		return x.(b)
	}
	sort.Slice(xs, func(i, j int) bool { return bytes.Compare(key(xs[i]), key(xs[j])) < 0 })
	return xs
}
