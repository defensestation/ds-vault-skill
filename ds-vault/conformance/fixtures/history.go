package fixtures

import (
	"bytes"
	"fmt"
	"slices"
	"sort"
)

type approval struct {
	purpose string
	by      device
	inPlan  bool // a vault device, so its KEM key is included
}

// A change is one entry: an optional new head and an optional plan.
type change struct {
	record    m
	head      m
	signer    device
	headUse   string
	plan      m
	approvals []approval
	signAs    string // negative cases only: purpose actually signed
	before    b      // root before this change, when it differs
	handovers a
	badSlot   bool     // negative cases only: the two slots hold different keys
	badCheck  bool     // negative cases only: the check value is wrong
	reversed  bool     // negative cases only: the approvals are in the wrong order
	drop      []uint64 // negative cases only: fields left out of the entry
}

func entryBox(root, vault b, number uint64, previous b, c change) b {
	body := m{1: enc(c.record)}
	if previous == nil { // only in entry 1
		previous = make(b, 48)
	}
	if c.handovers != nil {
		body[2] = c.handovers
	}
	if c.head != nil {
		use := c.headUse
		if use == "" {
			use = "head"
		}
		h := enc(c.head)
		body[3], body[4], body[5], body[6] = h, c.signer.sign(use, h), c.signer.spk, c.signer.kpk
	}
	if c.plan != nil {
		p, list := enc(c.plan), a{}
		sort.Slice(c.approvals, func(i, j int) bool {
			x, y := c.approvals[i], c.approvals[j]
			return x.purpose < y.purpose || x.purpose == y.purpose && bytes.Compare(x.by.spk, y.by.spk) < 0
		})
		if c.reversed {
			slices.Reverse(c.approvals)
		}
		for _, x := range c.approvals {
			kem, use := b{}, x.purpose
			if x.inPlan {
				kem = x.by.kpk
			}
			if c.signAs != "" {
				use = c.signAs
			}
			list = append(list, a{x.purpose, x.by.spk, kem, x.by.sign(use, p)})
		}
		body[7], body[8] = p, list
	}
	for _, k := range c.drop {
		delete(body, k)
	}
	before, text := root, enc(body)
	if c.before != nil {
		before = c.before
	}
	id := fmt.Sprintf("entry %d %x", number, digest(cat(previous, text, b(fmt.Sprint(c.badSlot, c.badCheck)))))
	salt, key := fake("salt "+id, 32), fake("key "+id, 32)
	ctx := cat(context(entry, vault, make(b, 32), number), previous)
	check, other := hash("entry-key", cat(salt, key)), key
	if c.badCheck {
		check = hash("entry-key", cat(salt, root))
	}
	if c.badSlot {
		other = fake("other "+id, 32)
	}
	const overhead = 248
	return cat(header(entry), previous, salt, check,
		seal(kdf(root, "record", vault, 32), "entry-after", salt, ctx, other),
		seal(kdf(before, "record", vault, 32), "entry-before", salt, ctx, key),
		seal(key, "box", salt, ctx, pad(text, fit(entry, len(text)+4+overhead), overhead)))
}
func with(x m, changes m) m {
	out := m{}
	for k, v := range x {
		out[k] = v
	}
	for k, v := range changes {
		out[k] = v
	}
	return out
}
func approver(d device) b          { return hash("approver", d.spk) }
func tip(number uint64, entry b) b { return cat(u64(number), digest(entry)) }
