package fixtures

import (
	"bytes"
	"fmt"
	"slices"
	"sort"
)

const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

func base32(x b) string {
	var out b
	acc, bits := 0, 0
	for _, c := range x {
		acc, bits = acc<<8|int(c), bits+8
		for bits >= 5 {
			out = append(out, alphabet[acc>>(bits-5)&31])
			bits -= 5
		}
	}
	if bits > 0 {
		out = append(out, alphabet[acc<<(5-bits)&31])
	}
	var s b
	for i, c := range out {
		if i > 0 && i%5 == 0 {
			s = append(s, '-')
		}
		s = append(s, c)
	}
	return string(s)
}

// Each part is withheld from one person (family) or one pair (business).
// Pairs are in lexicographic order. Indices here start at zero.
func exclusions(n int) (out [][]int) {
	switch n {
	case 3:
		return [][]int{{0}, {1}, {2}}
	case 5:
		for i := 0; i < n; i++ {
			for j := i + 1; j < n; j++ {
				out = append(out, []int{i, j})
			}
		}
		return out
	default:
		panic("unsupported trustee count")
	}
}

type dealing struct {
	bytes  b
	digest b
	people []device // in the order of their IDs
	parts  []b
}

func deal(name string, vault, root b, people []device, now int) dealing {
	people = append([]device{}, people...)
	sort.Slice(people, func(i, j int) bool { return bytes.Compare(people[i].id, people[j].id) < 0 })
	id := fake(name+" dealing", 32)
	parts := make([]b, len(exclusions(len(people))))
	last := append(b{}, root...)
	for i := 0; i < len(parts)-1; i++ {
		parts[i] = fake(fmt.Sprintf("%s part %d", name, i+1), 32)
		for j, x := range parts[i] {
			last[j] ^= x
		}
	}
	parts[len(parts)-1] = last
	ids, digests := a{}, a{}
	for _, p := range people {
		ids = append(ids, p.id)
	}
	for i, part := range parts {
		digests = append(digests, hash("part", cat(id, b{byte(i + 1)}, part)))
	}
	raw := enc(m{1: vault, 2: id, 3: hash("root", cat(vault, root)), 4: ids, 5: digests, 6: 72, 7: now})
	return dealing{raw, hash("dealing", raw), people, parts}
}
func (d dealing) ids() (ids a) {
	for _, p := range d.people {
		ids = append(ids, p.id)
	}
	return
}

// How the owner record lists them: ID and signing key digest.
func (d dealing) listed() a { return listPeople(d.people...) }
func listPeople(people ...device) (list a) {
	for _, p := range people {
		list = append(list, a{p.id, approver(p)})
	}
	return
}
func (d dealing) held(i int) (out b) {
	for j, excluded := range exclusions(len(d.people)) {
		if !slices.Contains(excluded, i) {
			out = append(out, d.parts[j]...)
		}
	}
	return
}

// What the owner's device sends to person i.
func (d dealing) share(from device, i int, card b) b {
	st := enc(m{1: d.bytes, 2: i + 1})
	ss, kem := encapsulate(d.people[i], fmt.Sprintf("share %x %d", d.digest, i))
	sealed := seal(ss, "share", kem, st, enc(m{1: "Sam", 2: d.held(i), 3: card, 4: a{"sam@home.example", "+1 555 0100"}}))
	return enc(a{st, kem, sealed, from.spk, from.kpk, from.sign("share", enc(a{st, kem, sealed}))})
}

// What person i sends to the owner's new device.
func (d dealing) release(i int, signer, to device, parts, card b) b {
	st := enc(m{1: d.bytes, 2: i + 1, 3: to.id})
	ss, kem := encapsulate(to, fmt.Sprintf("release %x %d %x", d.digest, i, parts))
	sealed := seal(ss, "release", kem, st, enc(m{1: parts, 2: card}))
	return enc(a{st, kem, sealed, signer.spk, signer.kpk, signer.sign("release", enc(a{st, kem, sealed}))})
}
