// Package fixtures writes public deterministic test data. Never use these keys,
// salts or signatures for real vaults.
package fixtures

import (
	"bytes"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"os"
	"slices"
	"sort"
)

// Generate writes the complete mixed-vault fixture set to standard output.
func Generate() {
	const now = 29800000 // minutes
	vault, root := fake("vault", 32), fake("root", 32)
	d1, d2, friend := newDevice("laptop"), newDevice("phone"), newDevice("friend")
	personal, sensitive := fake("locker personal", 32), fake("locker sensitive", 32)
	key := func(label string) b { return kdf(root, label, vault, 32) }
	zero := make(b, 32)

	// The sensitive locker has an extra lock.
	extra, sensitiveKey := fake("extra secret", 32), fake("sensitive locker key", 32)
	slotSalt := fake("slot salt", 32)
	slot := cat(slotSalt, seal(extra, "slot", slotSalt, cat(vault, sensitive), sensitiveKey))
	lockerKey := map[string]b{
		string(personal):  kdf(root, "locker", cat(vault, personal), 32),
		string(sensitive): sensitiveKey,
	}

	type stored struct {
		locker, id b
		name       string
		kind       int
		dest       a
		version    uint64
		values     a
		handle     m
		passkey    m
		files      a
	}
	signer := newDevice("release key")
	login := stored{personal, fake("item login", 32), "Example bank", 1, a{"bank.example"}, 2,
		a{a{2, 2, "User name", b("sam")}, a{2, 1, "Password", b("synthetic-password-2")}}, nil, nil, nil}
	secret := stored{personal, fake("item secret", 32), "Orders database", 2, a{"db.internal.example"}, 1,
		a{a{2, 5, "Current", b("synthetic-db-2")}, a{3, 5, "Previous", b("synthetic-db-1")}}, nil, nil, nil}
	handle := stored{sensitive, fake("item handle", 32), "Release signing", 3, a{}, 1, nil,
		m{1: fake("provider", 32), 2: b("key-1"), 3: signer.spk}, nil, nil}
	small, large := b("Synthetic recovery notes.\n"), bytes.Repeat(b("synthetic scan 0123456789abcdef\n"), 50000)
	papers := stored{personal, fake("item papers", 32), "House papers", 4, a{}, 1, a{}, nil, nil,
		sorted(a{attach(vault, "notes.txt", small), attach(vault, "scan.pdf", large)})}
	// Three passkeys, one per signature type. The first has no PRF seeds.
	passkeys := []passkey{ecPasskey("passkey 1", elliptic.P256(), 32), edPasskey("passkey 2"), mlPasskey("passkey 3")}
	sites := []string{"bank.example", "mail.example", "xn--bcher-kva.example"}
	oneSeed := fake("passkey prf 2", 32)
	seeds := []b{nil, cat(oneSeed, oneSeed), cat(fake("passkey prf 3 verified", 32), fake("passkey prf 3 present", 32))}
	passkeyOf := func(i int) m {
		x := m{1: fake(fmt.Sprint("credential ", i), 32), 2: sites[i], 3: fake(fmt.Sprint("user handle ", i), 16),
			4: passkeys[i].pkcs8, 5: "sam@" + sites[i], 6: "Sam"}
		if seeds[i] != nil {
			x[7] = seeds[i]
		}
		return x
	}
	passkeyItem := func(i int) stored {
		return stored{personal, fake(fmt.Sprint("item passkey ", i), 32), "Passkey for " + sites[i], 5, a{sites[i]}, 1, nil, nil, passkeyOf(i), nil}
	}

	wrapFor := func(e stored) b {
		return kdf(lockerKey[string(e.locker)], "wrap", cat(vault, e.locker, e.id, u64(e.version)), 32)
	}
	books := map[string]a{}
	var loginBox b
	for _, e := range []stored{login, secret, handle, passkeyItem(0), passkeyItem(1), passkeyItem(2), papers} {
		body := m{1: e.id, 2: e.kind, 3: 1, 4: e.dest, 7: now}
		switch {
		case e.values != nil:
			body[5] = e.values
		case e.handle != nil:
			body[6] = e.handle
		default:
			body[8] = e.passkey
		}
		if e.files != nil {
			body[9] = e.files
		}
		x := itemBox(wrapFor(e), fake("data "+e.name, 32), vault, e.id, e.version, enc(body))
		if e.kind == 1 {
			loginBox = x
		}
		books[string(e.locker)] = append(books[string(e.locker)], m{1: e.id, 2: e.name, 3: e.kind, 4: e.dest, 5: a{put(x), e.version}})
	}
	bookLink := func(locker b, version uint64) a {
		k := kdf(lockerKey[string(locker)], "book", cat(vault, locker), 32)
		return a{put(box(book, k, vault, locker, version, enc(m{1: locker, 2: sorted(books[string(locker)])}))), version}
	}

	app := fake("app", 32)
	dev := func(d device, name string) m { return m{1: d.id, 2: name, 3: d.spk, 4: d.kpk, 5: now - 1000} }
	controlBody := m{
		1: sorted(a{dev(d1, "Laptop"), dev(d2, "Phone")}), 2: a{},
		3: a{m{1: app, 2: "Orders service", 3: digest(b("synthetic build")), 4: 3, 5: 1}},
		4: a{m{1: fake("permission", 32), 2: app, 3: secret.id, 4: 3, 5: now + 10000, 6: 60, 7: 1, 8: 1, 9: 4}},
		5: a{m{1: 2, 2: fake("nonce", 32), 3: app, 4: handle.id, 5: 4, 6: digest(b("release 2.4")), 7: now + 60, 8: 1, 9: 1, 10: 4}},
		6: a{m{1: 1, 2: app, 3: handle.id, 4: 4, 5: digest(b("release 2.3")), 6: now - 50, 7: 2}},
		7: a{}, 8: a{}, 9: 3,
		10: sorted(a{m{1: fake("register", 32), 2: 1, 3: 2, 4: "https://git.example/vault.git"}, m{1: fake("provider 1", 32), 2: 2, 3: 2, 4: "https://git.example/vault.git"},
			m{1: fake("provider 3", 32), 2: 2, 3: 1, 4: "/srv/vault-copy"}}),
	}
	controlLink := a{put(box(control, key("control"), vault, zero, 3, enc(controlBody))), 3}
	top, sub := fake("folder top", 32), fake("folder sub", 32)
	folderBody := m{1: sorted(a{m{1: top, 3: "Work", 4: a{}}, m{1: sub, 2: top, 3: "Production", 4: a{secret.id}}})}
	folderLink := a{put(box(folders, key("folders"), vault, zero, 1, enc(folderBody))), 1}

	// The log links signed pages, so it survives being sealed again.
	pages := []b{enc(m{1: vault, 2: d1.id, 3: 1, 5: a{a{now - 9, 2, login.id, b{}, 2}}, 6: 1})}
	pages = append(pages, enc(m{1: vault, 2: d1.id, 3: 2, 4: hash("log", pages[0]), 5: a{a{now, 2, login.id, b{}, 2}, a{now, 3, secret.id, app, 2}}, 6: 3}))
	sealLog := func(key b, pages ...b) (boxes []b) {
		for i, page := range pages {
			body := m{1: page, 2: d1.sign("activity", page)}
			if i > 0 {
				body[3] = digest(boxes[i-1])
			}
			boxes = append(boxes, box(activity, key, vault, d1.id, uint64(i+1), enc(body)))
		}
		return
	}
	logs := sealLog(key("activity"), pages...)
	put(logs[0])
	logBox := logs[1]
	const sequence, epoch, number = 7, 4, 42
	previous := digest(b("previous synthetic cover"))
	coverBody := m{1: sequence, 2: previous,
		3: sorted(a{m{1: personal, 2: "Personal", 3: bookLink(personal, 5)}, m{1: sensitive, 2: "Sensitive", 3: bookLink(sensitive, 2), 4: slot}}),
		4: controlLink, 5: folderLink, 6: a{a{d1.id, 2, put(logBox)}}, 7: now}
	coverBox := box(cover, key("cover"), vault, zero, sequence, enc(coverBody))
	coverDigest := put(coverBox)

	// History: entry 40 is already accepted, 41 saves and 42 changes storage.
	commitment := hash("root", cat(vault, root))
	p1, p2, p3 := fake("provider 1", 32), fake("provider 2", 32), fake("provider 3", 32)
	register, removed := fake("register", 32), newDevice("removed tablet")
	owner, second, operator, recovery := newDevice("owner key"), newDevice("second key"), newDevice("operator key"), newDevice("recovery key")
	approvers := a{a{1, approver(owner)}}
	for role := 2; role <= 9; role++ {
		key := second
		if role == 8 {
			key = operator
		}
		approvers = append(approvers, a{role, approver(key)})
	}
	r40 := m{1: fake("owner", 32), 2: vault, 3: sequence - 1, 4: previous, 5: register, 6: epoch, 7: 1,
		8: a{1}, 9: commitment, 10: approver(recovery), 11: a{}, 12: sorted(a{d1.id, d2.id}), 13: a{removed.id},
		14: a{2, a{p1, p2}}, 15: false, 16: 1, 17: approvers}
	saveOn := func(old m, d device, cover b) change {
		seq := old[3].(int) + 1
		return change{record: with(old, m{3: seq, 4: cover}), signer: d,
			head: m{1: vault, 2: seq, 3: cover, 4: old[4], 5: old[6], 6: d.id, 7: hash("record", enc(old))}}
	}
	planOn := func(old m, action int, params a, after m, approvals ...approval) change {
		next := with(old, after)
		return change{record: next, approvals: approvals, plan: m{1: hash("record", enc(old)), 2: action, 3: params,
			4: next[5], 5: next[14], 6: next[4], 7: uint64(now*60 + 600)}}
	}
	older := with(r40, m{3: sequence - 2, 4: digest(b("older cover"))})
	first := entryBox(root, vault, number-2, digest(b("older entry")), saveOn(older, d1, previous))
	saving := saveOn(r40, d1, coverDigest)
	e41 := entryBox(root, vault, number-1, put(first), saving)
	r41 := saving.record
	byOwner, byRelocation := approval{purpose: "plan/owner", by: owner}, approval{purpose: "plan/relocation", by: second}
	moving := planOn(r41, 2, a{}, m{6: epoch + 1, 14: a{2, a{p1, p3}}}, byOwner, byRelocation)
	e42 := entryBox(root, vault, number, put(e41), moving)
	r42, last := moving.record, put(e42)

	// Possible next entries. The refused ones are sealed correctly, so only
	// the history rules can reject them.
	next := digest(b("next synthetic cover"))
	type offer struct {
		Name string `json:"name"`
		Box  b      `json:"box"`
		Root b      `json:"root"`
	}
	at := func(name string, key b, n uint64, parent b, c change) offer {
		c.before = root
		return offer{name, entryBox(key, vault, n, parent, c), key}
	}
	on := func(name string, c change) offer { return at(name, root, number+1, last, c) }
	third, newRoot := newDevice("new phone"), fake("new root", 32)
	newRecovery, newApprovers := newDevice("new recovery key"), a{a{1, approver(third)}}
	recovering := planOn(r42, 7, a{third.id, hash("root", cat(vault, newRoot)), approver(newRecovery), newApprovers},
		m{3: sequence + 1, 4: next, 6: epoch + 2, 7: 2, 9: hash("root", cat(vault, newRoot)), 10: approver(newRecovery),
			11: sorted(a{commitment, approver(recovery)}), 12: a{third.id}, 13: sorted(a{removed.id, d1.id, d2.id}), 17: newApprovers},
		approval{purpose: "plan/recovery", by: recovery})
	recovering.head, recovering.signer = saveOn(r42, third, next).head, third
	removing := planOn(r42, 4, a{d1.id, d2.id}, m{3: sequence + 1, 4: next, 6: epoch + 2, 12: a{d1.id}, 13: sorted(a{removed.id, d2.id})},
		byOwner, approval{purpose: "plan/membership", by: second})
	removing.head, removing.signer = saveOn(r42, d1, next).head, d1
	back := m{6: epoch + 2, 14: a{2, a{p1, p2}}}
	edit := func(c change, f func(*change)) change { f(&c); return c }
	accepted := []offer{
		on("save by the other device", saveOn(r42, d2, next)),
		on("freeze", planOn(r42, 10, a{}, m{15: true}, approval{"plan/writer", d1, true})),
		on("clean up", planOn(r42, 9, a{}, m{16: 2}, approval{"plan/writer", d2, true})),
		on("remove a device", removing),
		at("recover with a new root", newRoot, number+1, last, recovering),
	}
	refused := []offer{
		on("save by a removed device", saveOn(r42, removed, next)),
		on("save by an unknown device", saveOn(r42, third, next)),
		on("head signed for another purpose", edit(saveOn(r42, d1, next), func(c *change) { c.headUse = "activity" })),
		on("save that also adds a writer", edit(saveOn(r42, d1, next), func(c *change) {
			c.record = with(c.record, m{12: sorted(a{d1.id, d2.id, third.id})})
		})),
		on("save made for an older record", edit(saveOn(r42, d1, next), func(c *change) {
			c.head = with(c.head, m{7: hash("record", enc(r41))})
		})),
		on("storage change without relocation approval", planOn(r42, 2, a{}, back, byOwner)),
		on("approval signed for another role", edit(planOn(r42, 2, a{}, back, byOwner, byRelocation), func(c *change) { c.signAs = "plan/owner" })),
		on("approval by the wrong key", planOn(r42, 2, a{}, back, byOwner, approval{purpose: "plan/relocation", by: owner})),
		on("fewer copies without consent", planOn(r42, 2, a{}, m{6: epoch + 2, 14: a{1, a{p1}}}, byOwner, byRelocation)),
		on("used approval offered again", edit(planOn(r42, 2, a{}, back, byOwner, byRelocation), func(c *change) { c.plan = moving.plan })),
		on("storage change that also changes approvers", planOn(r42, 2, a{}, with(back, m{17: newApprovers}), byOwner, byRelocation)),
		on("removal approved only by the owner", edit(removing, func(c *change) { c.approvals = c.approvals[1:] })),
		on("save with approvals for no plan", edit(saveOn(r42, d1, next), func(c *change) { c.plan, c.approvals, c.drop = removing.plan, removing.approvals, []uint64{7} })),
		at("entry that skips its parent", root, number+1, digest(e41), saveOn(r42, d1, next)),
	}
	// The remaining kinds of change on the same vault.
	newRegister, joiner, code2 := fake("register 2", 32), newDevice("new laptop"), newDevice("replacement recovery key")
	bySecond := func(role string) approval { return approval{purpose: "plan/" + role, by: second} }
	byWriter := func(d device) approval { return approval{"plan/writer", d, true} }
	byCosigner := func(d device) approval { return approval{"plan/cosigner", d, true} }
	byNewKey := func(d device) approval { return approval{purpose: "plan/new-recovery", by: d} }
	byCode := func(d device) approval { return approval{purpose: "plan/recovery", by: d} }
	without := func(c change, purpose string) change {
		kept := []approval{}
		for _, x := range c.approvals {
			if x.purpose != purpose {
				kept = append(kept, x)
			}
		}
		if len(kept) == len(c.approvals) {
			panic("nothing removed: " + purpose)
		}
		c.approvals = kept
		return c
	}
	headed := func(old m, d device, c change) change {
		c.head, c.signer = saveOn(old, d, next).head, d
		return c
	}
	move := planOn(r42, 1, a{}, m{5: newRegister, 6: epoch + 2}, byOwner, approval{purpose: "plan/handoff", by: operator})
	enrollOn := func(old m, sponsor, d device) change {
		return headed(old, sponsor, planOn(old, 3, a{sponsor.id, d.id}, m{3: old[3].(int) + 1, 4: next, 6: old[6].(int) + 1,
			12: sorted(append(append(a{}, old[12].(a)...), d.id))}, byOwner, bySecond("membership"), approval{"plan/joining", d, true}))
	}
	loseOn := func(lost a) change {
		return headed(r42, d1, planOn(r42, 5, a{lost, a{digest(b("synthetic book"))}}, m{3: sequence + 1, 4: next, 6: epoch + 2}, byOwner, bySecond("loss")))
	}
	rotateTo := func(credential b, by approval) change {
		return headed(r42, d1, planOn(r42, 8, a{d1.id, hash("root", cat(vault, newRoot)), credential, a{d1.id}},
			m{3: sequence + 1, 4: next, 6: epoch + 2, 7: 2, 9: hash("root", cat(vault, newRoot)), 10: credential,
				11: sorted(a{commitment, approver(recovery)}), 12: a{d1.id}, 13: sorted(a{removed.id, d2.id})}, byOwner, by))
	}
	// One handover per kept device. The seal needs its KEM key and the old root.
	handover := func(d device, n uint64, old, key, commitment b) a {
		ss, ct := encapsulate(d, fmt.Sprintf("handover %d %x", n, d.id))
		return a{d.id, ct, seal(cat(ss, old), "handover", ct, cat(vault, d.id, commitment, u64(n)), key)}
	}
	// Device d changes the root from old to key and keeps the listed devices.
	rotateKeeping := func(before m, d device, n uint64, old, key, credential b, keep []device, by approval) change {
		c, ids, hands, dropped := hash("root", cat(vault, key)), a{}, a{}, append(a{}, before[13].(a)...)
		for _, k := range keep {
			ids = append(ids, k.id)
			if !bytes.Equal(k.id, d.id) {
				hands = append(hands, handover(k, n, old, key, c))
			}
		}
		for _, w := range before[12].(a) {
			stays := false
			for _, id := range ids {
				stays = stays || bytes.Equal(id.(b), w.(b))
			}
			if !stays {
				dropped = append(dropped, w)
			}
		}
		out := headed(before, d, planOn(before, 8, a{d.id, c, credential, sorted(ids)},
			m{3: before[3].(int) + 1, 4: next, 6: before[6].(int) + 1, 7: before[7].(int) + 1, 9: c, 10: credential,
				11: sorted(append(a{before[9], before[10]}, before[11].(a)...)), 12: ids, 13: sorted(dropped)}, byOwner, by))
		out.before, out.handovers = old, sorted(hands)
		return out
	}
	keepBoth := rotateKeeping(r42, d1, number+1, root, newRoot, approver(newRecovery), []device{d1, d2}, byCosigner(d2))
	altered := func(c change, edit func(*change)) change { edit(&c); return c }
	recoverySet := func(old m, d device, profile int, credential b, approvals ...approval) change {
		return planOn(old, 11, a{d.id, a{profile}, credential}, m{6: old[6].(int) + 1, 7: old[7].(int) + 1, 8: a{profile}, 10: credential,
			11: sorted(append(a{old[10]}, old[11].(a)...))}, approvals...)
	}
	replaced := recoverySet(r42, d1, 2, approver(code2), byOwner, byWriter(d1), byNewKey(code2), byCode(recovery))
	noKey := digest(b("synthetic random credential"))
	disabled := recoverySet(r42, d1, 0, noKey, byOwner, byWriter(d1), byCode(recovery))
	// Replace one approval key in every role it holds.
	swapKey := func(old m, d device, lost, fresh device, approvals ...approval) change {
		list := a{}
		for _, x := range old[17].(a) {
			role, key := x.(a)[0], x.(a)[1].(b)
			if bytes.Equal(key, approver(lost)) {
				key = approver(fresh)
			}
			list = append(list, a{role, key})
		}
		return planOn(old, 12, a{d.id, approver(lost), approver(fresh)}, m{6: old[6].(int) + 1,
			11: sorted(append(a{approver(lost)}, old[11].(a)...)), 17: list}, append(approvals, byWriter(d), approval{purpose: "plan/new-approver", by: fresh})...)
	}
	spare := newDevice("spare approval key")
	other := func(d device) approval { return approval{purpose: "plan/other-approver", by: d} }
	swapSecond := swapKey(r42, d1, second, spare, byOwner, byCode(recovery))
	swapOwner := swapKey(r42, d1, owner, spare, byCode(recovery), other(second))
	// Action 14 signs the entire proposed role list. These test proposals start
	// from the original nine roles. An empty device removes a role.
	propose := func(changes map[int]device) (out a) {
		for _, row := range approvers {
			n := row.(a)[0].(int)
			if d, ok := changes[n]; !ok {
				out = append(out, row)
			} else if d.spk != nil {
				out = append(out, a{n, approver(d)})
			}
		}
		return
	}
	changeRoles := func(old m, writer device, roles a, approvals ...approval) change {
		retired := append(a{}, old[11].(a)...)
		for _, row := range old[17].(a) {
			key := row.(a)[1].(b)
			if !slices.ContainsFunc(roles, func(x any) bool { return bytes.Equal(key, x.(a)[1].(b)) }) &&
				!slices.ContainsFunc(retired, func(x any) bool { return bytes.Equal(key, x.(b)) }) {
				retired = append(retired, key)
			}
		}
		return planOn(old, 14, a{writer.id, roles}, m{6: old[6].(int) + 1, 11: sorted(retired), 17: roles}, append(approvals, byWriter(writer))...)
	}
	acceptRole := func(d device) approval { return approval{purpose: "plan/new-approver", by: d} }
	splitRoles := propose(map[int]device{2: spare})
	delegate := changeRoles(r42, d1, splitRoles, byOwner, other(second), acceptRole(spare))
	dropOperator := changeRoles(r42, d1, propose(map[int]device{8: {}}), byOwner, other(second))
	onlyOwnerRoles := approvers[:1]
	accepted = append(accepted,
		on("split membership from the other roles", delegate),
		on("remove the operator and retire its key", dropOperator),
		on("grant two roles with one acceptance", changeRoles(r42, d1, propose(map[int]device{2: spare, 3: spare}), byOwner, byCode(recovery), acceptRole(spare))),
		on("split roles across two recipients", changeRoles(r42, d1, propose(map[int]device{3: spare, 4: friend}), byOwner, other(second), acceptRole(spare), acceptRole(friend))),
		on("retire a key holding several roles only once", changeRoles(r42, d1, onlyOwnerRoles, byOwner, byCode(recovery))),
		on("replace an approval key with the owner and another key", swapKey(r42, d1, operator, spare, byOwner, other(second))),
		on("replace an approval key with the owner and the recovery key", swapSecond),
		on("replace a lost owner key", swapOwner),
		on("move to another register", move),
		on("enroll a device", enrollOn(r42, d1, joiner)),
		on("accept a named loss", loseOn(a{digest(b("synthetic lost item"))})),
		at("rotate the root with a second device", newRoot, number+1, last, rotateTo(approver(newRecovery), byCosigner(d2))),
		at("rotate the root and keep the other device", newRoot, number+1, last, keepBoth),
		on("replace recovery with the current recovery key", replaced),
		on("turn recovery off with the current recovery key", disabled),
	)
	refused = append(refused,
		on("role change without a writer", without(delegate, "plan/writer")),
		on("role change from a removed writer", changeRoles(r42, removed, splitRoles, byOwner, other(second), acceptRole(spare))),
		on("role change without the owner", without(delegate, "plan/owner")),
		on("role change without a second authority", without(delegate, "plan/other-approver")),
		on("operator vouches for role change", changeRoles(r42, d1, splitRoles, byOwner, other(operator), acceptRole(spare))),
		on("incoming membership key vouches for itself", changeRoles(r42, d1, splitRoles, byOwner, other(spare), acceptRole(spare))),
		on("current membership key approves its own gain", changeRoles(r42, d1, propose(map[int]device{8: second}), byOwner, other(second), acceptRole(second))),
		on("role change missing acceptance", without(delegate, "plan/new-approver")),
		on("unrelated key accepts a role", changeRoles(r42, d1, splitRoles, byOwner, other(second), acceptRole(friend))),
		on("role change removes the owner", changeRoles(r42, d1, approvers[1:], byOwner, other(second))),
		on("role change transfers ownership", changeRoles(r42, d1, propose(map[int]device{1: spare}), byOwner, other(second), acceptRole(spare))),
		on("role change duplicates a role", changeRoles(r42, d1, a{approvers[0], approvers[1], approvers[1]}, byOwner, other(second))),
		on("role change adds an unknown role", changeRoles(r42, d1, a{approvers[0], a{10, approver(spare)}}, byOwner, other(second), acceptRole(spare))),
		on("role change grants to recovery key", changeRoles(r42, d1, propose(map[int]device{2: recovery}), byOwner, other(second), acceptRole(recovery))),
		on("role change without a change", changeRoles(r42, d1, approvers, byOwner, other(second))),
		on("role change skips retirement", altered(dropOperator, func(c *change) { c.record = with(c.record, m{11: a{}}) })),
		on("role change also changes the root commitment", altered(delegate, func(c *change) { c.record = with(c.record, m{9: digest(newRoot)}) })),
		on("move without the old operator", without(move, "plan/handoff")),
		on("enrollment the new device did not sign", without(enrollOn(r42, d1, joiner), "plan/joining")),
		on("enrollment of a removed device", enrollOn(r42, d1, removed)),
		on("loss approved only by the owner", without(loseOn(a{digest(b("synthetic lost item"))}), "plan/loss")),
		on("loss that names nothing", loseOn(a{})),
		at("rotation approved only by the same device", newRoot, number+1, last, rotateTo(approver(newRecovery), byCosigner(d1))),
		at("rotation that keeps the old recovery key", newRoot, number+1, last, rotateTo(approver(recovery), byCosigner(d2))),
		at("rotation without a handover for a kept device", newRoot, number+1, last, altered(keepBoth, func(c *change) { c.handovers = nil })),
		at("handover to a device that was not kept", newRoot, number+1, last, altered(rotateTo(approver(newRecovery), byCosigner(d2)),
			func(c *change) {
				c.handovers = a{handover(d2, number+1, root, newRoot, hash("root", cat(vault, newRoot)))}
			})),
		at("rotation that brings back a removed device", newRoot, number+1, last,
			rotateKeeping(r42, d1, number+1, root, newRoot, approver(newRecovery), []device{d1, removed}, byCosigner(d2))),
		at("rotation that leaves out the rotating device", newRoot, number+1, last,
			rotateKeeping(r42, d1, number+1, root, newRoot, approver(newRecovery), []device{d2}, byCosigner(d2))),
		at("rotation that keeps more devices than approved", newRoot, number+1, last, altered(rotateTo(approver(newRecovery), byCosigner(d2)),
			func(c *change) { c.record, c.handovers = keepBoth.record, keepBoth.handovers })),
		on("handover in an ordinary save", altered(saveOn(r42, d1, next), func(c *change) { c.handovers = keepBoth.handovers })),
		on("entry whose two slots hold different keys", altered(saveOn(r42, d1, next), func(c *change) { c.badSlot = true })),
		on("entry with a false key check", altered(saveOn(r42, d1, next), func(c *change) { c.badCheck = true })),
		on("approval key replaced by the owner key and a device", without(swapSecond, "plan/recovery")),
		on("lost key approves its own replacement", swapKey(r42, d1, second, spare, byOwner, other(second))),
		on("approval key replaced with help from the register's operator", swapKey(r42, d1, second, spare, byOwner, other(operator))),
		on("owner key replaced without the recovery key", without(swapOwner, "plan/recovery")),
		on("owner key replaced with only the recovery key", without(swapOwner, "plan/other-approver")),
		on("approval key replaced without a device", without(swapSecond, "plan/writer")),
		on("approval key replaced from a removed device", swapKey(r42, removed, second, spare, byOwner, byCode(recovery))),
		on("new approval key that nobody holds", without(swapSecond, "plan/new-approver")),
		on("new approval key that already has a role", swapKey(r42, d1, operator, owner, byOwner, other(second))),
		on("recovery key becomes an approval key", swapKey(r42, d1, operator, recovery, byOwner, other(second))),
		on("replacement of a key that has no role", swapKey(r42, d1, code2, spare, byOwner, other(second))),
		on("replacement that also takes the owner role", altered(swapSecond, func(c *change) {
			list := append(a{}, c.record[17].(a)...)
			list[0] = a{1, approver(spare)}
			c.record = with(c.record, m{17: list})
		})),
		on("reconcile when nothing is frozen", planOn(r42, 6, a{}, m{6: epoch + 2}, byOwner)),
		on("recovery replaced without the current recovery key", without(recoverySet(r42, d1, 2, approver(code2),
			byOwner, byWriter(d1), byNewKey(code2), bySecond("independent"), byCode(recovery)), "plan/recovery")),
		on("recovery turned off by the owner key alone", without(disabled, "plan/recovery")),
		on("recovery key used before", recoverySet(r42, d1, 1, approver(recovery), byOwner, byWriter(d1), byNewKey(recovery), byCode(recovery))),
	)

	// Entries whose signatures are all real, but that name someone else, hide a
	// second change or don't fit their action.
	signedBy := func(c change, d device) change { c.signer = d; return c }
	recoverAs := func(d device, writers, blocked a) change {
		c := altered(recovering, func(c *change) {
			params := append(a{d.id}, c.plan[3].(a)[1:]...)
			c.record = with(c.record, m{12: writers, 13: blocked})
			c.plan = with(c.plan, m{3: params})
		})
		return headed(r42, d, c)
	}
	planWith := func(c change, record, plan m) change {
		c.record, c.plan = with(c.record, record), with(c.plan, plan)
		return c
	}
	refused = append(refused,
		on("save by a removed device in another device's name", signedBy(saveOn(r42, d1, next), removed)),
		on("removal that also moves the register", planWith(removing, m{5: newRegister}, m{4: newRegister})),
		on("removal that also changes storage", planWith(removing, m{14: a{2, a{p1, p2}}}, m{5: a{2, a{p1, p2}}})),
		on("removal with an approval that isn't needed", altered(removing, func(c *change) {
			c.approvals = append(append([]approval{}, c.approvals...), byRelocation)
		})),
		on("removal with its approvals in the wrong order", altered(removing, func(c *change) {
			c.approvals, c.reversed = append([]approval{}, c.approvals...), true
		})),
		on("removal whose plan names another cover sheet", planWith(removing, nil, m{6: digest(b("unseen cover"))})),
		on("removal approved for an older state of the vault", planWith(removing, nil, m{1: hash("record", enc(r40))})),
		on("one role approved by two keys", altered(removing, func(c *change) {
			c.approvals = append(append([]approval{}, c.approvals...), approval{purpose: "plan/membership", by: owner})
		})),
		on("removal of a device that isn't there", headed(r42, d1, planOn(r42, 4, a{d1.id, joiner.id},
			m{3: sequence + 1, 4: next, 6: epoch + 2, 13: sorted(a{removed.id, joiner.id})}, byOwner, bySecond("membership")))),
		on("move to the same register", planOn(r42, 1, a{}, m{6: epoch + 2}, byOwner, approval{purpose: "plan/handoff", by: operator})),
		on("storage change that changes nothing", planOn(r42, 2, a{}, m{6: epoch + 2}, byOwner, byRelocation)),
		on("storage change that also saves", headed(r42, d1, planOn(r42, 2, a{}, with(back, m{3: sequence + 1, 4: next}), byOwner, byRelocation))),
		on("unknown action", planOn(r42, 15, a{}, m{6: epoch + 2}, byOwner)),
		on("loss accepted by a removed device", altered(loseOn(a{digest(b("synthetic lost item"))}), func(c *change) {
			c.head, c.signer = saveOn(r42, removed, next).head, removed
		})),
		at("recovery to a removed device", newRoot, number+1, last, recoverAs(removed, a{removed.id}, sorted(a{removed.id, d1.id, d2.id}))),
		at("recovery to a device that already saves", newRoot, number+1, last, recoverAs(d1, a{d1.id}, sorted(a{removed.id, d2.id}))),
	)
	// The entry where a device without a history has to start.
	startRefused := []offer{
		at("start signed by a device in another's name", newRoot, number+1, last, signedBy(recovering, removed)),
		at("start signed by a device that may not save", newRoot, number+1, last, headed(r42, removed, recovering)),
		at("start whose record names another cover sheet", newRoot, number+1, last, altered(recovering, func(c *change) {
			c.record = with(c.record, m{4: digest(b("unseen cover"))})
		})),
		at("start whose record names another root", newRoot, number+1, last, altered(recovering, func(c *change) {
			c.record = with(c.record, m{9: commitment})
		})),
	}

	// Several entries in a row, on this vault after entry 42 or on a new vault.
	type step struct {
		Box  b `json:"box"`
		Root b `json:"root"`
	}
	type chain struct {
		Name    string `json:"name"`
		Vault   b      `json:"vault"`
		Creates bool   `json:"creates"`
		Profile int    `json:"profile"`
		Steps   []step `json:"steps"`
	}
	type link struct {
		key b
		c   change
	}
	build := func(name string, vault b, creates bool, links ...link) chain {
		out, n, parent := chain{Name: name, Vault: vault, Creates: creates}, uint64(number), last
		if creates {
			n, parent = 0, nil
		}
		for i, l := range links {
			n++
			if i > 0 {
				l.c.before = links[i-1].key
			} else if !creates {
				l.c.before = root
			}
			x := entryBox(l.key, vault, n, parent, l.c)
			parent, out.Steps = digest(x), append(out.Steps, step{x, l.key})
			out.Profile = l.c.record[8].(a)[0].(int)
		}
		return out
	}
	freezing := planOn(r42, 10, a{}, m{15: true}, byWriter(d1))
	rf := freezing.record
	reconciling := planOn(rf, 6, a{}, m{6: epoch + 2, 15: false}, byOwner, bySecond("resolution"), bySecond("fence"))
	frozenRecovery := headed(rf, third, planOn(rf, 7, recovering.plan[3].(a), with(recovering.record, m{15: false}),
		byCode(recovery), bySecond("resolution"), bySecond("fence")))

	// A vault made without recovery. The variant uses one key for every role.
	vault2, root2, root3 := fake("vault 2", 32), fake("root 2", 32), fake("root 3", 32)
	commit2 := func(key b) b { return hash("root", cat(vault2, key)) }
	firstCover := digest(b("first synthetic cover"))
	createWith := func(approvers a, changes m) change {
		r := with(m{1: fake("owner", 32), 2: vault2, 3: 1, 4: firstCover, 5: fake("register 3", 32), 6: 1, 7: 0, 8: a{0},
			9: commit2(root2), 10: make(b, 48), 11: a{}, 12: a{d1.id}, 13: a{}, 14: a{1, a{p1}}, 15: false, 16: 1, 17: approvers}, changes)
		return change{record: r, signer: d1, head: m{1: vault2, 2: 1, 3: firstCover, 5: 0, 6: d1.id}}
	}
	creating := createWith(approvers, nil)
	oneKey := a{}
	for role := 1; role <= 9; role++ {
		oneKey = append(oneKey, a{role, approver(owner)})
	}
	creatingOneKey := createWith(oneKey, nil)
	c1, c1one := creating.record, creatingOneKey.record
	adding := recoverySet(c1, d1, 1, approver(code2), byOwner, byWriter(d1), byNewKey(code2), bySecond("independent"))
	recover2 := func(old m, code device) change {
		c := commit2(root3)
		return headed(old, third, planOn(old, 7, a{third.id, c, approver(newRecovery), newApprovers},
			m{3: old[3].(int) + 1, 4: next, 6: old[6].(int) + 1, 7: old[7].(int) + 1, 9: c, 10: approver(newRecovery),
				11: sorted(append(a{old[9], old[10]}, old[11].(a)...)), 12: a{third.id}, 13: sorted(append(a{}, old[12].(a)...)), 17: newApprovers}, byCode(code)))
	}
	joining := enrollOn(c1, d1, d2)
	joining.head = with(joining.head, m{1: vault2})
	c2 := joining.record
	adding2 := recoverySet(c2, d1, 1, approver(code2), byOwner, byWriter(d1), byNewKey(code2), byCosigner(d2))
	leaving := headed(c2, d1, planOn(c2, 4, a{d1.id, d2.id}, m{3: 3, 4: next, 6: 3, 12: a{d1.id}, 13: a{d2.id}}, byOwner, bySecond("membership")))
	c3 := leaving.record
	freezing2 := planOn(c1, 10, a{}, m{15: true}, byWriter(d1))
	recovering2, recoveringNone := recover2(adding.record, code2), recover2(c1, code2)
	for _, c := range []*change{&leaving, &recovering2, &recoveringNone} {
		c.head = with(c.head, m{1: vault2})
	}
	// After the second key is replaced, only the spare can approve.
	rs := swapSecond.record
	removeAfter := func(old m, key device) change {
		return headed(old, d1, planOn(old, 4, a{d1.id, d2.id}, m{3: sequence + 1, 4: next, 6: epoch + 3, 12: a{d1.id}, 13: sorted(a{removed.id, d2.id})},
			byOwner, approval{purpose: "plan/membership", by: key}))
	}
	removal := func(key device) change { return removeAfter(rs, key) }
	badApprovers := a{a{1, approver(third)}, a{2, approver(second)}}
	bringBack := headed(rs, third, planOn(rs, 7, a{third.id, hash("root", cat(vault, newRoot)), approver(newRecovery), badApprovers},
		m{3: sequence + 1, 4: next, 6: epoch + 3, 7: 2, 9: hash("root", cat(vault, newRoot)), 10: approver(newRecovery),
			11: sorted(append(a{commitment, approver(recovery)}, rs[11].(a)...)), 12: a{third.id}, 13: sorted(a{removed.id, d1.id, d2.id}), 17: badApprovers}, byCode(recovery)))
	// Recovery through three trusted people, any two of whom are enough.
	alex, blair, casey := newDevice("trusted person 1"), newDevice("trusted person 2"), newDevice("trusted person 3")
	people := deal("first", vault, root, []device{alex, blair, casey}, now)
	byPerson := func(role string, xs ...device) (out []approval) {
		for _, x := range xs {
			out = append(out, approval{"plan/" + role, x, true})
		}
		return
	}
	trust := func(old m, ids a, count int, credential b, accepted []device, approvals ...approval) change {
		profile := a{3, ids, count}
		return planOn(old, 11, a{d1.id, profile, credential}, m{6: old[6].(int) + 1, 7: old[7].(int) + 1, 8: profile, 10: credential,
			11: sorted(append(a{old[10]}, old[11].(a)...))}, append(append(approvals, byOwner, byWriter(d1)), byPerson("new-trustee", accepted...)...)...)
	}
	trusting := trust(r42, people.listed(), 2, people.digest, people.people, byCode(recovery))
	rp := trusting.record
	nextPeople := deal("second", vault, newRoot, people.people, now+10)
	drew, evan := newDevice("trusted person 4"), newDevice("trusted person 5")
	business := deal("business", vault, root, []device{alex, blair, casey, drew, evan}, now)
	nextBusiness := deal("new business", vault, newRoot, business.people, now+10)
	enrollFive := trust(r42, business.listed(), 3, business.digest, business.people, byCode(recovery))
	rb := enrollFive.record
	recoverWith := func(old m, d device, fresh a, approvals ...approval) change {
		c := hash("root", cat(vault, newRoot))
		credential := nextPeople.digest
		if len(old[8].(a)[1].(a)) == 5 {
			credential = nextBusiness.digest
		}
		return headed(old, d, planOn(old, 7, a{d.id, c, credential, fresh},
			m{3: old[3].(int) + 1, 4: next, 6: old[6].(int) + 1, 7: old[7].(int) + 1, 9: c, 10: credential,
				11: sorted(append(a{old[9], old[10]}, old[11].(a)...)), 12: a{d.id}, 13: sorted(append(a{removed.id}, old[12].(a)...)), 17: fresh}, approvals...))
	}
	peopleRotate := func(approvals ...approval) change {
		c := hash("root", cat(vault, newRoot))
		return headed(rp, d1, planOn(rp, 8, a{d1.id, c, nextPeople.digest, a{d1.id}},
			m{3: rp[3].(int) + 1, 4: next, 6: rp[6].(int) + 1, 7: rp[7].(int) + 1, 9: c, 10: nextPeople.digest,
				11: sorted(append(a{rp[9], rp[10]}, rp[11].(a)...)), 12: a{d1.id}, 13: sorted(a{removed.id, d2.id})}, append(approvals, byOwner)...))
	}

	r1, k1 := func(c change) link { return link{root, c} }, func(c change) link { return link{root2, c} }
	chainsAccepted := []chain{
		build("delegate membership then use it", vault, false, r1(delegate), r1(removeAfter(delegate.record, spare))),
		build("add back a removed role with a fresh key", vault, false, r1(dropOperator), r1(changeRoles(dropOperator.record, d1, propose(map[int]device{8: spare}), byOwner, other(second), acceptRole(spare)))),
		build("business trustees authorize role changes", vault, false, r1(enrollFive), r1(changeRoles(rb, d1, splitRoles, append(byPerson("trustee", alex, drew, evan), byOwner, acceptRole(spare))...))),
		build("freeze, then reconcile", vault, false, r1(freezing), r1(reconciling)),
		build("freeze, then recover", vault, false, r1(freezing), link{newRoot, frozenRecovery}),
		build("create a vault without recovery", vault2, true, k1(creating)),
		build("add recovery with a separate key, then recover", vault2, true, k1(creating), k1(adding), link{root3, recovering2}),
		build("add recovery with a second device", vault2, true, k1(creating), k1(joining), k1(adding2)),
	}
	chainsAccepted = append(chainsAccepted, build("replace an approval key, then use the new one", vault, false, r1(swapSecond), r1(removal(spare))))
	chainsAccepted = append(chainsAccepted,
		build("name three trusted people, then recover with two", vault, false, r1(trusting), link{newRoot, recoverWith(rp, third, newApprovers, byPerson("trustee", alex, casey)...)}),
		build("name five trusted people, then recover with three", vault, false, r1(enrollFive), link{newRoot, recoverWith(rb, third, newApprovers, byPerson("trustee", alex, drew, evan)...)}),
		build("switch from family to business recovery", vault, false, r1(trusting), r1(trust(rp, business.listed(), 3, business.digest, business.people, byPerson("trustee", alex, casey)...))),
		build("switch from business to family recovery", vault, false, r1(enrollFive), r1(trust(rb, people.listed(), 2, people.digest, people.people, byPerson("trustee", blair, casey, evan)...))),
		build("trusted people help to change the root", vault, false, r1(trusting), link{newRoot, peopleRotate(byPerson("trustee", blair, casey)...)}),
		build("trusted people agree to be replaced by a recovery key", vault, false, r1(trusting),
			r1(recoverySet(rp, d1, 1, approver(code2), append(byPerson("trustee", alex, blair), byOwner, byWriter(d1), byNewKey(code2))...))),
	)
	// A vault with nothing but an owner key can't be frozen, since nobody could unfreeze it.
	onlyOwner := createWith(a{a{1, approver(owner)}}, nil)
	withSecond := deal("with a lost key", vault, root, []device{alex, blair, second}, now)
	otherKey := listPeople(people.people...)
	otherKey[1].(a)[1] = approver(friend)
	twoAccept := []device{people.people[0], people.people[1]}
	withDevice := deal("with a device", vault, root, []device{alex, blair, d2}, now)
	withOwner := deal("with the owner key", vault, root, []device{alex, blair, owner}, now)
	sharedKey := createWith(approvers, m{8: a{1}, 10: approver(second)})
	chainsRefused := []chain{
		build("old membership key still approves after split", vault, false, r1(delegate), r1(removeAfter(delegate.record, second))),
		build("role change through a frozen vault", vault, false, r1(freezing), r1(changeRoles(rf, d1, splitRoles, byOwner, other(second), acceptRole(spare)))),
		build("role change restores a retired key", vault, false, r1(dropOperator), r1(changeRoles(dropOperator.record, d1, approvers, byOwner, other(second), acceptRole(operator)))),
		build("role change grants a trustee approval power", vault, false, r1(trusting), r1(changeRoles(rp, d1, propose(map[int]device{2: alex}), byOwner, other(second), acceptRole(alex)))),
		build("role change disables independent recovery", vault, false, r1(replaced), r1(changeRoles(replaced.record, d1, propose(map[int]device{6: {}}), byOwner, other(second)))),
		build("role change removes every second authority", vault2, true, k1(creating), k1(changeRoles(c1, d1, onlyOwnerRoles, byOwner, other(second)))),
		build("stale role change after another plan", vault, false, r1(delegate), r1(dropOperator)),
		build("business enrollment missing the fifth approval", vault, false, r1(trust(r42, business.listed(), 3, business.digest, business.people[:4], byCode(recovery)))),
		build("business enrollment with threshold two", vault, false, r1(trust(r42, business.listed(), 2, business.digest, business.people, byCode(recovery)))),
		build("business recovery with two approvals", vault, false, r1(enrollFive), link{newRoot, recoverWith(rb, third, newApprovers, byPerson("trustee", alex, evan)...)}),
		build("business recovery with a stranger", vault, false, r1(enrollFive), link{newRoot, recoverWith(rb, third, newApprovers, byPerson("trustee", alex, evan, friend)...)}),
		build("switch to family with two business approvals", vault, false, r1(enrollFive), r1(trust(rb, people.listed(), 2, people.digest, people.people, byPerson("trustee", alex, casey)...))),
		build("freeze a vault that nobody could unfreeze", vault2, true, k1(onlyOwner), k1(planOn(onlyOwner.record, 10, a{}, m{15: true}, byWriter(d1)))),
		build("recovery that leaves no owner key", vault, false, r1(trusting), link{newRoot, recoverWith(rp, third, a{a{2, approver(second)}}, byPerson("trustee", alex, casey)...)}),
		build("recovery with one role listed twice", vault, false, r1(trusting), link{newRoot, recoverWith(rp, third, a{a{1, approver(third)}, a{1, approver(second)}}, byPerson("trustee", alex, casey)...)}),
		build("recovery that makes a trusted person an approver", vault, false, r1(trusting), link{newRoot, recoverWith(rp, third, a{a{1, approver(alex)}}, byPerson("trustee", blair, casey)...)}),
		build("trusted person's key takes over an approval key", vault, false, r1(trusting), r1(swapKey(rp, d1, second, alex, append(byPerson("trustee", blair, casey), byOwner)...))),
		build("lost approval key named as a trusted person", vault, false, r1(swapSecond), r1(trust(rs, withSecond.listed(), 2, withSecond.digest, withSecond.people, byCode(recovery)))),
		build("trusted person listed with another key", vault, false, r1(trust(r42, otherKey, 2, people.digest, people.people, byCode(recovery)))),
		build("recover with one trusted person", vault, false, r1(trusting), link{newRoot, recoverWith(rp, third, newApprovers, byPerson("trustee", alex)...)}),
		build("recover with a stranger as the second person", vault, false, r1(trusting), link{newRoot, recoverWith(rp, third, newApprovers, byPerson("trustee", alex, friend)...)}),
		build("recover with the recovery key that was replaced", vault, false, r1(trusting), link{newRoot, recoverWith(rp, third, newApprovers, byCode(recovery))}),
		build("trusted person becomes the new device", vault, false, r1(trusting), link{newRoot, recoverWith(rp, alex, newApprovers, byPerson("trustee", blair, casey)...)}),
		build("trusted person joins as a device", vault, false, r1(trusting), r1(enrollOn(rp, d1, alex))),
		build("trusted people named without the current recovery key", vault, false, r1(without(trusting, "plan/recovery"))),
		build("trusted people named before all three accept", vault, false, r1(trust(r42, people.listed(), 2, people.digest, twoAccept, byCode(recovery)))),
		build("trusted people named with one enough", vault, false, r1(trust(r42, people.listed(), 1, people.digest, people.people, byCode(recovery)))),
		build("only two trusted people named", vault, false, r1(trust(r42, people.listed()[:2], 2, people.digest, twoAccept, byCode(recovery)))),
		build("one trusted person named twice", vault, false, r1(trust(r42, a{people.listed()[0], people.listed()[0], people.listed()[1]}, 2, people.digest, twoAccept, byCode(recovery)))),
		build("own device named as a trusted person", vault, false, r1(trust(r42, withDevice.listed(), 2, withDevice.digest, withDevice.people, byCode(recovery)))),
		build("owner key named as a trusted person", vault, false, r1(trust(r42, withOwner.listed(), 2, withOwner.digest, withOwner.people, byCode(recovery)))),
		build("vault created with trusted people", vault2, true, k1(createWith(approvers, m{8: a{3, people.listed(), 2}, 10: people.digest}))),
		build("replaced key still tries to approve", vault, false, r1(swapSecond), r1(removal(second))),
		build("replaced key comes back in another replacement", vault, false, r1(swapSecond), r1(swapKey(rs, d1, spare, second, byOwner, byCode(recovery)))),
		build("replaced key comes back through recovery", vault, false, r1(swapSecond), link{newRoot, bringBack}),
		build("approval key replaced while frozen", vault, false, r1(freezing), r1(swapKey(rf, d1, second, spare, byOwner, byCode(recovery)))),
		build("save while frozen", vault, false, r1(freezing), r1(saveOn(rf, d1, next))),
		build("reconcile without a resolution", vault, false, r1(freezing), r1(without(reconciling, "plan/resolution"))),
		build("recover while frozen without a fence", vault, false, r1(freezing), link{newRoot, without(frozenRecovery, "plan/fence")}),
		build("vault created with two writers", vault2, true, k1(createWith(approvers, m{12: sorted(a{d1.id, d2.id})}))),
		build("vault created with a blocked device", vault2, true, k1(createWith(approvers, m{13: a{d2.id}}))),
		build("vault created with a retired key", vault2, true, k1(createWith(approvers, m{11: a{approver(second)}}))),
		build("vault created frozen", vault2, true, k1(createWith(approvers, m{15: true}))),
		build("vault created at a later epoch", vault2, true, k1(createWith(approvers, m{6: 5}))),
		build("vault created by another device than its writer", vault2, true, k1(signedBy(creating, d2))),
		build("one key counted as recovery key and approval key", vault2, true, k1(sharedKey),
			k1(swapKey(sharedKey.record, d1, operator, spare, byOwner, byCode(second)))),
		build("vault created for another root", vault2, true, k1(createWith(approvers, m{9: commit2(root3)}))),
		build("recover a vault that has no recovery", vault2, true, k1(creating), link{root3, recoveringNone}),
		build("add recovery with a device and the owner key", vault2, true, k1(creating), k1(without(adding, "plan/independent"))),
		build("add recovery with one key in both roles", vault2, true, k1(creatingOneKey), k1(recoverySet(c1one, d1, 1, approver(code2),
			byOwner, byWriter(d1), byNewKey(code2), approval{purpose: "plan/independent", by: owner}))),
		build("add recovery with one device signing twice", vault2, true, k1(creating), k1(recoverySet(c1, d1, 1, approver(code2),
			byOwner, byWriter(d1), byNewKey(code2), byCosigner(d1)))),
		build("add recovery without a device", vault2, true, k1(creating), k1(without(adding, "plan/writer"))),
		build("add recovery from a removed device", vault2, true, k1(creating), k1(joining), k1(leaving), k1(recoverySet(c3, d2, 1, approver(code2),
			byOwner, byWriter(d2), byNewKey(code2), bySecond("independent")))),
		build("add a recovery key nobody holds", vault2, true, k1(creating), k1(without(adding, "plan/new-recovery"))),
		build("add recovery while frozen", vault2, true, k1(creating), k1(freezing2), k1(recoverySet(freezing2.record, d1, 1, approver(code2),
			byOwner, byWriter(d1), byNewKey(code2), bySecond("independent")))),
	}

	// Two root changes while some devices are away. A laptop joins, then is
	// stolen and left off the list. Phone and desktop stay both times.
	joinedLaptop, lastRoot := enrollOn(r42, d1, joiner), fake("last root", 32)
	theft := rotateKeeping(joinedLaptop.record, d1, number+2, root, newRoot, approver(newRecovery), []device{d1, d2}, byCosigner(d2))
	later := rotateKeeping(theft.record, d1, number+3, newRoot, lastRoot, approver(newDevice("third recovery key")), []device{d1, d2}, byCosigner(d2))
	away := build("two root changes, then a save", vault, false, r1(joinedLaptop), link{newRoot, theft}, link{lastRoot, later},
		link{lastRoot, saveOn(later.record, d1, digest(b("cover after two root changes")))})
	badHandover := altered(keepBoth, func(c *change) {
		c.handovers = a{handover(d2, number+1, root, lastRoot, hash("root", cat(vault, newRoot)))}
	})
	badHandover.before = root

	// Another valid entry with the same number: a split history.
	fork := entryBox(root, vault, number, digest(e41), saveOn(r41, d2, next))

	witnesses := []device{newDevice("witness 1"), newDevice("witness 2"), newDevice("witness 3"), newDevice("witness 4")}
	digests := a{}
	for _, w := range witnesses {
		digests = append(digests, approver(w))
	}
	group := enc(a{3, sorted(digests)})
	vote := func(slot uint64, members ...device) b {
		st, votes := enc(a{hash("witnesses", group)[:32], slot, tip(number, e42)}), a{}
		for _, w := range members {
			votes = append(votes, a{w.spk, w.sign("witness", st)})
		}
		return enc(a{group, st, votes})
	}
	card := enc(m{1: vault, 2: a{register, 2, "https://git.example/vault.git"}, 3: a{a{hash("witnesses", group)[:32], 6, "https://witness.example"}},
		4: a{a{p1, 2, "https://git.example/vault.git"}, a{p3, 1, "/srv/vault-copy"}}})

	password, chip, usalt := "correct horse battery staple éclair", fake("chip", 32), fake("unlock salt", 32)
	unlock := unlockBox(1, vault, d1.id, zero, usalt, 65536, 3, 1, password, chip, root)
	extraUnlock := unlockBox(2, vault, d1.id, sensitive, fake("extra salt", 32), 0, 0, 0, "", fake("security key", 32), extra)

	padBytes, kitID := fake("pad", 32), fake("kit", 8)
	half := func(target, n byte, id, share b) string {
		x := cat(b{1, target, n}, id, share)
		return base32(cat(x, hash("kit", x)[:4]))
	}
	halves := func(target byte, id, pad, secret b) []string {
		masked := make(b, 32)
		for i := range secret {
			masked[i] = secret[i] ^ pad[i]
		}
		return []string{half(target, 1, id, pad), half(target, 2, id, masked)}
	}
	kit := halves(1, kitID, padBytes, root)
	lockKit := halves(2, fake("lock kit", 8), fake("lock pad", 32), extra)
	// Same kit ID as the root kit, so only the target tells them apart.
	mixedHalf := halves(2, kitID, padBytes, extra)[1]
	oldLockKit := halves(2, fake("old lock kit", 8), fake("old lock pad", 32), fake("replaced extra secret", 32))

	ss, ct := encapsulate(friend, "delivery encapsulation")
	ds := enc(m{1: vault, 2: d1.id, 3: hash("recipient", friend.kpk), 4: login.id, 5: login.version, 6: digest(loginBox), 7: 1, 8: uint64(now*60 + 3600)})
	dataKey := fake("data "+login.name, 32)
	deliver := func(secret, kem b) b {
		sealed := seal(secret, "delivery", kem, ds, dataKey)
		return enc(a{ds, kem, sealed, d1.sign("delivery", enc(a{ds, kem, sealed})), loginBox})
	}
	delivery := deliver(ss, ct)
	// The sender signs everything but the item box, so someone who already has
	// its data key could put another one there. Only the digest shows it.
	otherItem := itemBox(wrapFor(login), dataKey, vault, login.id, login.version,
		enc(m{1: login.id, 2: 1, 3: 1, 4: login.dest, 5: a{a{2, 1, "Password", b("not the real one")}}, 7: now}))
	swappedItem := enc(a{ds, ct, seal(ss, "delivery", ct, ds, dataKey), d1.sign("delivery", enc(a{ds, ct, seal(ss, "delivery", ct, ds, dataKey)})), otherItem})
	// Signed messages that try to do without X25519. One sends a zero key, which
	// forces an all-zero result. The other leaves the X25519 part out.
	var friendKey mlkem1024.PublicKey
	if err := friendKey.Unpack(friend.kpk[:mlkem1024.PublicKeySize]); err != nil {
		panic(err)
	}
	only, onlyCT := make(b, 32), make(b, mlkem1024.CiphertextSize)
	friendKey.EncapsulateTo(onlyCT, only, fake("ML-KEM alone", 32))
	zeroKEM := cat(onlyCT, zero)
	zeroX := deliver(combine(only, zero, zeroKEM, friend.kpk), zeroKEM)
	noX := deliver(only, onlyCT)

	qr := fake("pairing secret", 32)
	ps, pct := encapsulate(d2, "pairing encapsulation")
	pst := enc(m{1: vault, 2: d1.id, 3: d2.id, 4: epoch + 1, 5: tip(number, e42)})
	psealed := seal(cat(ps, qr), "pairing", pct, pst, root)
	pairing := enc(a{pst, pct, psealed, d1.spk, d1.kpk, d1.sign("pairing", enc(a{pst, pct, psealed}))})
	otherSponsor := enc(a{pst, pct, psealed, friend.spk, friend.kpk, friend.sign("pairing", enc(a{pst, pct, psealed}))})

	channel, relay := fake("channel", 32), newDevice("relay")
	members := []b{fake("member 1", 32), fake("member 2", 32)}
	contribution, publication := round(fake("group", 32), channel, members, relay, delivery)

	// Structurally bad covers, sealed correctly so only the parser can object.
	badCover := func(name string, plain func(b) b) map[string]any {
		salt, ctx := fake("bad "+name, 32), context(cover, vault, zero, sequence)
		x := cat(header(cover), salt, seal(key("cover"), "box", salt, ctx, plain(pad(enc(coverBody), 16384, 56))))
		return map[string]any{"name": name, "box": x}
	}
	good := enc(coverBody)
	bad := []any{
		badCover("padding is not zero", func(p b) b { p[len(p)-1] = 1; return p }),
		badCover("length exceeds the box", func(p b) b { copy(p, u32(uint32(len(p)))); return p }),
		badCover("bytes after the body", func(p b) b { copy(p, u32(uint32(len(good)+1))); return p }),
		badCover("number not in shortest form", func(b) b {
			return pad(cat(good[:1], b{1, 0x18, sequence}, good[3:]), 16384, 56)
		}),
		badCover("duplicate key", func(b) b {
			return pad(cat(b{good[0] + 1}, good[1:3], good[1:]), 16384, 56)
		}),
		badCover("unknown key below 64", func(b) b {
			x := m{20: 1}
			for k, v := range coverBody {
				x[k] = v
			}
			return pad(enc(x), 16384, 56)
		}),
		badCover("sequence differs from the link", func(b) b {
			x := m{}
			for k, v := range coverBody {
				x[k] = v
			}
			x[1] = sequence + 1
			return pad(enc(x), 16384, 56)
		}),
	}

	// Keys of 64 and above are kept unread, so here only the parser can object.
	extraField := func(name string, value ...byte) {
		bad = append(bad, badCover(name, func(b) b { return pad(cat(b{good[0] + 1}, good[1:], b{0x18, 64}, value), 16384, 56) }))
	}
	extraField("null", 0xf6)
	extraField("negative number", 0x20)
	extraField("floating-point number", 0xf9, 0x3c, 0)
	extraField("tag", 0xc1, 0)
	extraField("bytes without a length", 0x5f, 0x41, 1, 0xff)
	extraField("contents nested too deep", append(bytes.Repeat(b{0x81}, 8), 0)...)
	extraField("text not in NFC form", append(b{0x63}, "e\u0301"...)...)
	extraField("text that isn't UTF-8", 0x61, 0xff)
	extraField("array that ends early", 0x82, 0)

	// Whole vaults with one fault. Each is a real save by a live device: the
	// history is right and every box opens. Only the contents are wrong.
	type vaultWith struct {
		Name  string `json:"name"`
		Tip   b      `json:"tip"`
		Boxes []b    `json:"boxes"`

		record, cover m
	}
	type contents struct {
		editSecret                           bool       // replace the application secret while preserving every other entry
		sharing                              m          // a new sharing box
		more                                 []stored   // further items in the personal locker
		after                                *vaultWith // builds on this one and keeps its other boxes
		control, folders, cover, item, entry m
		book                                 m // changes to the personal book
		bookEntries                          a // instead of the usual ones
	}
	forge := func(name string, c contents) vaultWith {
		out := vaultWith{Name: name}
		add := func(x b) b { out.Boxes = append(out.Boxes, x); return digest(x) }
		sealed := func(kind byte, label string, version uint64, body m) a {
			return a{add(box(kind, key(label), vault, zero, version, enc(body))), version}
		}
		changes := m{1: sequence + 1, 2: coverDigest}
		n, parent, seq, version := uint64(number+1), last, sequence+1, uint64(4)
		old, coverBody := r42, coverBody
		if c.after != nil {
			out.Boxes = append(out.Boxes, c.after.Boxes...)
			n, parent, seq, version = n+1, digest(c.after.Boxes[len(c.after.Boxes)-1]), seq+1, version+1
			old, coverBody = c.after.record, c.after.cover
			changes = m{1: seq, 2: old[4]}
		}
		if c.control != nil {
			changes[4] = sealed(control, "control", version, with(controlBody, c.control))
		}
		if c.sharing != nil {
			changes[8] = sealed(sharing, "sharing", 1, c.sharing)
		}
		if c.folders != nil {
			changes[5] = sealed(folders, "folders", 2, c.folders)
		}
		if c.item != nil || c.entry != nil || c.book != nil || c.bookEntries != nil || c.more != nil {
			e := login
			if c.editSecret {
				e = secret
			}
			e.version++
			body := with(m{1: e.id, 2: e.kind, 3: 1, 4: e.dest, 5: e.values, 7: now}, c.item)
			for k, v := range body {
				if v == nil {
					delete(body, k)
				}
			}
			x := add(itemBox(wrapFor(e), fake("forged data "+name, 32), vault, e.id, e.version, enc(body)))
			list := a{with(m{1: e.id, 2: e.name, 3: e.kind, 4: e.dest, 5: a{x, e.version}}, c.entry)}
			for _, y := range books[string(personal)] {
				if !bytes.Equal(y.(m)[1].(b), e.id) {
					list = append(list, y)
				}
			}
			for _, y := range c.more {
				body := m{1: y.id, 2: y.kind, 3: 4, 4: y.dest, 5: y.values, 7: now}
				list = append(list, m{1: y.id, 2: y.name, 3: y.kind, 4: y.dest, 5: a{add(itemBox(wrapFor(y), fake("more "+name+y.name, 32), vault, y.id, y.version, enc(body))), y.version}})
			}
			list = sorted(list)
			if c.bookEntries != nil {
				list = append(append(a{}, c.bookEntries...), list...)
			}
			k := kdf(lockerKey[string(personal)], "book", cat(vault, personal), 32)
			link := a{add(box(book, k, vault, personal, 6, enc(with(m{1: personal, 2: list}, c.book)))), 6}
			lockers := a{}
			for _, l := range coverBody[3].(a) {
				if bytes.Equal(l.(m)[1].(b), personal) {
					l = with(l.(m), m{3: link})
				}
				lockers = append(lockers, l)
			}
			changes[3] = lockers
		}
		out.cover = with(with(coverBody, changes), c.cover)
		x := add(box(cover, key("cover"), vault, zero, uint64(seq), enc(out.cover)))
		saving := saveOn(old, d1, x)
		out.record = saving.record
		y := entryBox(root, vault, n, parent, saving)
		add(y)
		out.Tip = tip(n, y)
		return out
	}
	swapped := dev(d2, "Phone")
	swapped[3], swapped[4] = removed.spk, removed.kpk
	permission := func(changes m) a { return a{with(controlBody[4].(a)[0].(m), changes)} }
	folder := func(id, parent b) m { return m{1: id, 2: parent, 3: "Loop", 4: a{}} }
	ordered := sorted(a{dev(d1, "Laptop"), dev(d2, "Phone")})
	codeItem := func(code a) m {
		return m{5: a{a{2, 2, "User name", b("sam")}, a{2, 1, "Password", b("synthetic-password-2")}, a{2, 3, "One-time code", enc(code)}}}
	}
	// more replaces the place with the same ID, or adds one.
	placesWith := func(more ...m) a {
		out := a{}
		for _, x := range controlBody[10].(a) {
			if !slices.ContainsFunc(more, func(y m) bool { return bytes.Equal(x.(m)[1].(b), y[1].(b)) }) {
				out = append(out, x)
			}
		}
		for _, y := range more {
			if len(y) > 1 { // only an ID drops it
				out = append(out, y)
			}
		}
		return sorted(out)
	}
	storeAt := func(changes m) m {
		return with(m{1: p1, 2: 2, 3: 2, 4: "https://git.example/vault.git"}, changes)
	}
	// Sharing. Sam's vault holds an identity, and Ann is on the list of people.
	sam, ann, eve := newDevice("sharing identity of Sam"), newDevice("sharing identity of Ann"), newDevice("sharing identity of Eve")
	drop := func(name string, more ...any) a {
		return append(a{3, "https://vault.example", fake("drop "+name, 32)}, more...)
	}
	cardOf := func(who, signer device, name string) b {
		body := enc(m{1: name, 2: who.spk, 3: who.kpk, 4: drop("for Sam", fake("drop token", 32))})
		return enc(a{body, signer.sign("card", body)})
	}
	person := func(d device, name string, changes m) m {
		return with(m{1: d.id, 2: name, 3: d.spk, 4: d.kpk, 5: now, 6: 1, 7: drop("for Sam", fake("drop token", 32)), 8: drop("for Ann")}, changes)
	}
	shareID, gotID := fake("share", 32), fake("received share", 32)
	sentTo := func(changes m) m {
		return with(m{1: shareID, 2: ann.id, 3: vault, 4: login.id, 5: 3, 6: login.version, 7: 1, 8: now}, changes)
	}
	got := func(changes m) m {
		return with(m{1: gotID, 2: ann.id, 3: fake("vault of Ann", 32), 4: fake("item of Ann", 32), 5: 6, 6: 1, 7: secret.id, 8: secret.version}, changes)
	}
	sharingWith := func(changes m) m {
		return with(m{1: m{1: sam.sseed, 2: sam.kseed, 3: now}, 2: a{person(ann, "Ann", nil)}, 3: a{}, 4: a{sentTo(nil)}, 5: a{got(nil)},
			6: a{m{1: fake("team vault", 32), 2: "Family", 3: a{m{1: fake("team register", 32), 2: 1, 3: 3, 4: "https://vault.example"}}}}}, changes)
	}
	openCard := a{fake("drop open", 32), 3, "https://vault.example", now}
	usual := m{3: a{openCard}}
	labelled := dev(d1, "Laptop")
	labelled[6] = a{sam.id, "Sam"}
	sharingVault := forge("people, cards and shares", contents{sharing: sharingWith(usual), control: m{1: sorted(a{labelled, dev(d2, "Phone")})}})
	sharingRefused := []vaultWith{
		forge("person listed with someone else's keys", contents{sharing: sharingWith(with(usual, m{2: a{person(ann, "Ann", m{3: eve.spk, 4: eve.kpk})}}))}),
		forge("person in an unknown state", contents{sharing: sharingWith(with(usual, m{2: a{person(ann, "Ann", m{6: 4})}}))}),
		forge("person whose drop has no token", contents{sharing: sharingWith(with(usual, m{2: a{person(ann, "Ann", m{7: drop("for Sam")})}}))}),
		forge("same share listed twice", contents{sharing: sharingWith(with(usual, m{4: sorted(a{sentTo(nil), sentTo(m{1: fake("share again", 32)})})}))}),
		forge("same received item listed twice", contents{sharing: sharingWith(with(usual, m{5: sorted(a{got(nil), got(m{1: fake("received again", 32)})})}))}),
		forge("declined share that names an item", contents{sharing: sharingWith(with(usual, m{5: a{got(m{6: 3})}}))}),
		forge("open card without its time", contents{sharing: sharingWith(with(usual, m{3: a{a{fake("open card", 32), 3, "https://vault.example"}}}))}),
		forge("identity with half a key", contents{sharing: sharingWith(with(usual, m{1: m{1: sam.sseed, 2: sam.kseed[:64], 3: now}}))}),
		forge("device labelled with half a person", contents{control: m{1: sorted(a{with(dev(d1, "Laptop"), m{6: a{sam.id}}), dev(d2, "Phone")})}}),
	}
	// Letters from Sam to Ann.
	type letterOf struct {
		changes  m      // to the statement
		from     device // who signs
		to       device // whose key seals the parcel
		purpose  string
		itemBox  b
		delivery m       // changes to the delivery's own statement
		reply    *stored // Ann answers with an item of her own
	}
	annVault := fake("vault of Ann", 32)
	expiry := uint64(now*60 + 3600)
	parcel := func(name string, l letterOf) b {
		if l.from.id == nil {
			l.from = sam
		}
		if l.to.id == nil {
			l.to = ann
		}
		if l.purpose == "" {
			l.purpose = "letter"
		}
		if l.itemBox == nil {
			l.itemBox = loginBox
		}
		sender, reader, from, it, itsKey := sam, ann, vault, login, dataKey
		if l.reply != nil {
			sender, reader, from, it, itsKey = ann, sam, annVault, *l.reply, fake("reply data "+name, 32)
			l.from, l.to = ann, sam
			l.itemBox = itemBox(fake("reply wrap "+name, 32), itsKey, from, it.id, it.version, enc(m{1: it.id, 2: it.kind, 3: 1, 4: it.dest, 5: it.values, 7: now}))
		}
		whole := loginBox
		if l.reply != nil {
			whole = l.itemBox
		}
		st := m{1: sender.id, 2: reader.id, 3: from, 4: 7, 5: expiry, 6: 1, 7: it.id, 8: it.name}
		inner := b{}
		if kind, set := l.changes[6]; !set || kind == 1 {
			ds := enc(with(m{1: from, 2: sender.id, 3: hash("recipient", reader.kpk), 4: it.id, 5: it.version, 6: digest(whole), 7: 7, 8: expiry}, l.delivery))
			ss, ct := encapsulate(reader, "letter delivery "+name)
			sealed := seal(ss, "delivery", ct, ds, itsKey)
			inner = enc(a{ds, ct, sealed, sender.sign("delivery", enc(a{ds, ct, sealed})), l.itemBox})
			st[9] = digest(inner)
		}
		st = with(st, l.changes)
		for k, v := range st {
			if v == nil {
				delete(st, k)
			}
		}
		letter := enc(a{enc(st), l.from.sign(l.purpose, enc(st)), inner})
		size := 32768
		if len(letter)+4+8+1600+16 > size {
			size = 131072
		}
		h := cat(b("VLTL"), b{1, 0, 1, 0})
		ss, ct := encapsulate(l.to, "letter "+name)
		return cat(h, ct, seal(ss, "letter", ct, cat(h, l.to.id), pad(letter, size, 8+1600+16)))
	}
	ended, changed := m{6: 2, 4: 8, 8: nil}, m{6: 3, 4: 9, 7: nil, 8: nil}
	type named struct {
		Name   string `json:"name"`
		Parcel b      `json:"parcel"`
	}
	var lettersRefused []named
	badLetter := func(name string, l letterOf) {
		lettersRefused = append(lettersRefused, named{name, parcel(name, l)})
	}
	badLetter("letter for someone else", letterOf{changes: m{2: eve.id}})
	badLetter("letter that has expired", letterOf{changes: m{5: uint64(now*60 - 1)}, delivery: m{8: uint64(now*60 - 1)}})
	badLetter("letter that is valid for a year", letterOf{changes: m{5: uint64(now*60 + 365*86400)}, delivery: m{8: uint64(now*60 + 365*86400)}})
	badLetter("letter from a stranger", letterOf{changes: m{1: eve.id}, from: eve})
	badLetter("letter signed by someone else", letterOf{from: eve})
	badLetter("card signature used for a letter", letterOf{purpose: "card"})
	badLetter("letter of an unknown kind", letterOf{changes: m{6: 4}})
	badLetter("letter with another delivery", letterOf{changes: m{9: digest(b("another delivery"))}})
	badLetter("delivery with another number", letterOf{delivery: m{7: 6}})
	badLetter("delivery of another item", letterOf{delivery: m{4: secret.id}})
	badLetter("item without its name", letterOf{changes: m{8: nil}})
	badLetter("ended share without its item", letterOf{changes: with(ended, m{7: nil})})
	badLetter("letter with a damaged item", letterOf{itemBox: cat(loginBox[:len(loginBox)-1], b{loginBox[len(loginBox)-1] ^ 1})})
	badLetter("letter sealed for someone else", letterOf{to: eve})
	// Letters from Ann, for the vault above. Sam accepted the first item before.
	fromAnn := func(name, id, host, password string) *stored {
		return &stored{nil, fake(id, 32), name, 2, a{host}, 9, a{a{2, 2, "User name", b("ann")}, a{2, 5, "Current", b(password)}}, nil, nil, nil}
	}
	known := fromAnn("Orders database", "item of Ann", "db.internal.example", "synthetic-db-3")
	replies := map[string]b{
		"newer":       parcel("newer from Ann", letterOf{reply: known}),
		"moved":       parcel("moved by Ann", letterOf{reply: fromAnn("Orders database", "item of Ann", "other.example", "synthetic-db-4")}),
		"another":     parcel("another from Ann", letterOf{reply: fromAnn("Office door", "second item of Ann", "door.example", "synthetic-door-1")}),
		"ended":       parcel("ended by Ann", letterOf{reply: known, changes: ended}),
		"keysChanged": parcel("keys of Ann", letterOf{reply: known, changes: changed}),
	}
	// Read-only members, from the vault above.
	readers := func(old m, xs ...any) m { return with(old, m{18: sorted(a(xs))}) }
	screen, tv := newDevice("reader's phone"), newDevice("reader's screen")
	addReader := func(old m, sponsor, d device) change {
		list, writers := a{d.id}, a{}
		if x, ok := old[18].(a); ok {
			list = append(list, x...)
		}
		for _, w := range old[12].(a) {
			if !bytes.Equal(w.(b), d.id) {
				writers = append(writers, w)
			}
		}
		return headed(old, sponsor, planOn(old, 13, a{sponsor.id, d.id}, m{3: old[3].(int) + 1, 4: next, 6: old[6].(int) + 1, 12: writers, 18: sorted(list)},
			byOwner, bySecond("membership"), approval{"plan/joining", d, true}))
	}
	dropReaders := func(r m) m { out := with(r, nil); delete(out, 18); return out }
	joinReader := addReader(r42, d1, screen)
	rr := joinReader.record
	promoted := enrollOn(rr, d1, screen)
	promoted.record = dropReaders(promoted.record)
	leavingReader := headed(rr, d1, planOn(rr, 4, a{d1.id, screen.id}, m{3: rr[3].(int) + 1, 4: next, 6: rr[6].(int) + 1, 13: sorted(a{removed.id, screen.id})}, byOwner, bySecond("membership")))
	leavingReader.record = dropReaders(leavingReader.record)
	// Change the root and keep these readers.
	rotateReading := func(old m, n uint64, keep ...device) change {
		c := rotateKeeping(old, d1, n, root, newRoot, approver(newRecovery), []device{d1, d2}, byCosigner(d2))
		c.record = dropReaders(c.record)
		ids := a{}
		for _, k := range keep {
			ids = append(ids, k.id)
			c.handovers = append(c.handovers, handover(k, n, root, newRoot, hash("root", cat(vault, newRoot))))
		}
		blocked := append(a{}, c.record[13].(a)...)
		for _, x := range old[18].(a) {
			if !slices.ContainsFunc(keep, func(k device) bool { return bytes.Equal(k.id, x.(b)) }) {
				blocked = append(blocked, x)
			}
		}
		c.record, c.handovers = with(c.record, m{13: sorted(blocked)}), sorted(c.handovers)
		if len(ids) > 0 {
			c.record = with(c.record, m{18: sorted(ids)})
			c.plan = with(c.plan, m{3: append(append(a{}, c.plan[3].(a)...), sorted(ids))})
		}
		return c
	}
	recoverReading := func(keep bool) change {
		r := with(recovering.record, m{3: rr[3].(int) + 1, 6: rr[6].(int) + 1, 13: sorted(a{removed.id, d1.id, d2.id, screen.id})})
		if keep {
			r = readers(with(r, m{13: sorted(a{removed.id, d1.id, d2.id})}), screen.id)
		}
		c := headed(rr, third, planOn(rr, 7, recovering.plan[3].(a), r, byCode(recovery)))
		if !keep {
			c.record = dropReaders(c.record)
		}
		return c
	}
	readersAccepted := []chain{
		build("add a reader", vault, false, r1(joinReader)),
		build("save after a reader joined", vault, false, r1(joinReader), r1(saveOn(rr, d2, next))),
		build("make a reader a writer", vault, false, r1(joinReader), r1(promoted)),
		build("make a writer a reader", vault, false, r1(addReader(r42, d1, d2))),
		build("remove a reader", vault, false, r1(joinReader), r1(leavingReader)),
		build("change the root and keep a reader", vault, false, r1(joinReader), link{newRoot, rotateReading(rr, number+2, screen)}),
		build("change the root and leave a reader out", vault, false, r1(joinReader), link{newRoot, rotateReading(rr, number+2)}),
		build("recover a vault that had a reader", vault, false, r1(joinReader), link{newRoot, recoverReading(false)}),
	}
	demoted := addReader(r42, d1, d2)
	readersRefused := []chain{
		build("save by a reader", vault, false, r1(joinReader), r1(saveOn(rr, screen, next))),
		build("save by a writer who became a reader", vault, false, r1(demoted), r1(saveOn(demoted.record, d2, next))),
		build("freeze by a reader", vault, false, r1(joinReader), r1(planOn(rr, 10, a{}, m{15: true}, byWriter(screen)))),
		build("root changed with a reader as the second device", vault, false, r1(joinReader), link{newRoot, altered(rotateReading(rr, number+2, screen), func(c *change) { c.approvals = []approval{byOwner, byCosigner(screen)} })}),
		build("reader added without the membership key", vault, false, r1(without(joinReader, "plan/membership"))),
		build("reader that never agreed", vault, false, r1(without(joinReader, "plan/joining"))),
		build("reader added by a reader", vault, false, r1(joinReader), r1(addReader(rr, screen, tv))),
		build("removed device added as a reader", vault, false, r1(addReader(r42, d1, removed))),
		build("reader added twice", vault, false, r1(joinReader), r1(addReader(rr, d1, screen))),
		build("reader added in an ordinary save", vault, false, r1(altered(saveOn(r42, d1, next), func(c *change) { c.record = readers(c.record, screen.id) }))),
		build("new reader who also stays a writer", vault, false, r1(altered(demoted, func(c *change) { c.record = with(c.record, m{12: r42[12]}) }))),
		build("root changed for a reader without a handover", vault, false, r1(joinReader), link{newRoot, altered(rotateReading(rr, number+2, screen), func(c *change) { c.handovers = c.handovers[:1] })}),
		build("stranger kept as a reader", vault, false, r1(joinReader), link{newRoot, rotateReading(rr, number+2, screen, tv)}),
		build("root changed with an extra parameter", vault, false, r1(joinReader), link{newRoot, altered(rotateReading(rr, number+2, screen), func(c *change) { c.plan = with(c.plan, m{3: append(append(a{}, c.plan[3].(a)...), a{})}) })}),
		build("recovery that keeps a reader", vault, false, r1(joinReader), link{newRoot, recoverReading(true)}),
		build("reader named as a trusted person", vault, false, r1(altered(trusting, func(c *change) {})), r1(addReader(rp, d1, alex))),
	}

	// A service that connects to a host.
	svcCode := fake("service code", 20)
	connID := hash("connect", svcCode)[:16]
	connKey := kdf(svcCode, "connect", connID, 32)
	program := digest(b("synthetic service build"))
	measured := hash("service", cat(connID, program))
	ed := func(name string) b {
		return must(x509.MarshalPKCS8PrivateKey(ed25519.NewKeyFromSeed(fake(name, 32))))
	}
	keyID := func(k b) b { return hash("key-id", k)[:16] }
	kept := func(name string, id string, dest, values a) stored {
		return stored{personal, fake(id, 32), name, 2, dest, 1, values, nil, nil, nil}
	}
	signKey, oldSign, wrapKey, oldWrap := ed("signing key 2"), ed("signing key 1"), fake("wrapping key 2", 32), fake("wrapping key 1", 32)
	apiKey := kept("Mail service", "item mail", a{"smtp.example"}, a{a{2, 2, "User name", b("orders")}, a{2, 1, "Password", b("synthetic-mail-2")}, a{3, 1, "Password", b("synthetic-mail-1")}})
	signItem := kept("Receipt signing", "item signing", a{}, a{a{2, 6, "Key", signKey}, a{3, 6, "Key", oldSign}})
	wrapItem := kept("Orders encryption", "item wrapping", a{}, a{a{2, 7, "Key", wrapKey}, a{3, 7, "Key", oldWrap}})
	dbItem := kept("Orders database admin", "item database admin", a{"db.example"}, a{a{2, 2, "User name", b("maker")}, a{2, 1, "Password", b("synthetic-admin-1")}})
	cloudItem := kept("Cloud admin", "item cloud admin", a{"sts.example"}, a{a{2, 5, "Access key", b("synthetic-cloud-1")}})
	svc, other2 := fake("app service", 32), fake("app other", 32)
	paySecret := "synthetic/pay+key-1"
	payItem := kept("Payments", "item payments", a{"api.pay.example"}, a{a{2, 5, "API key", b(paySecret)}})
	crmItem := kept("Customer list", "item customers", a{"crm.example"}, a{a{2, 2, "User name", b("robot")}, a{2, 1, "Password", b("synthetic-crm-1")}})
	requestOf := func(method, url string, headers a, body string) b { return enc(a{method, url, headers, b(body)}) }
	refund := enc(a{"call", payItem.id, requestOf("POST", "https://api.pay.example/v1/refunds", a{a{"content-type", "application/json"}}, `{"payment":"made-up-7","amount":1200}`), b{}})
	toSign := enc(a{"sign", signItem.id, b("release 2.6"), b{}})
	askRefund, askSign := fake("ask refund", 32), fake("ask sign", 32)
	temp := func(item, app b, role string, minutes, most, ends int) m {
		return m{1: item, 2: app, 3: role, 4: minutes, 5: most, 6: ends}
	}
	loginName := func(item, app b, end int, name string) string {
		return fmt.Sprintf("v_%x_%08x_%x", hash("login", cat(vault, item, app))[:5], end, fake("login "+name, 5))
	}
	byBoth := func(xs ...m) a {
		sort.Slice(xs, func(i, j int) bool {
			return bytes.Compare(cat(xs[i][1].(b), xs[i][2].(b)), cat(xs[j][1].(b), xs[j][2].(b))) < 0
		})
		out := a{}
		for _, x := range xs {
			out = append(out, x)
		}
		return out
	}
	allow := func(name string, app, item b, action, perHour int) m {
		p := m{1: fake("allow "+name, 32), 2: app, 3: item, 4: action, 5: now + 10000, 7: 4, 8: 1, 9: epoch + 1}
		if perHour > 0 {
			p[6] = perHour
		}
		return p
	}
	releaseNonce := fake("release nonce", 32)
	serviceControl := m{
		3: sorted(a{controlBody[3].(a)[0], m{1: svc, 2: "Orders web", 3: measured, 4: 3, 5: 1}, m{1: other2, 2: "Reports", 3: hash("service", cat(connID, zero, b{0})), 4: 3, 5: 1}}),
		4: sorted(a{controlBody[4].(a)[0], allow("mail", svc, apiKey.id, 3, 0), allow("wrap", svc, wrapItem.id, 6, 2), allow("unwrap", svc, wrapItem.id, 5, 0), allow("receipts", svc, signItem.id, 4, 0), allow("reports", other2, apiKey.id, 3, 0),
			allow("odd", svc, signItem.id, 3, 0), allow("database", svc, dbItem.id, 12, 0), allow("admin", svc, dbItem.id, 3, 0), allow("cloud", svc, cloudItem.id, 12, 0), allow("no rule", svc, wrapItem.id, 12, 0),
			allow("pay", svc, payItem.id, 13, 0), allow("pay get", svc, payItem.id, 3, 0), allow("customers", other2, crmItem.id, 13, 0), with(allow("ask to sign", other2, signItem.id, 4, 0), m{10: true})}),
		5: a{controlBody[5].(a)[0], m{1: 3, 2: releaseNonce, 3: svc, 4: login.id, 5: 3, 6: hash("request", enc(a{"get", login.id, b{}, b{}})), 7: now + 60, 8: 1, 9: 1, 10: epoch + 1},
			m{1: 4, 2: releaseNonce, 3: svc, 4: signItem.id, 5: 4, 6: digest(b("release 2.5")), 7: now + 60, 8: 4, 9: 1, 10: epoch + 1}},
		9:  5,
		11: a{m{1: apiKey.id, 2: "Password", 3: 43200, 4: now}},
		12: byBoth(temp(dbItem.id, svc, "orders_read", 60, 2, 2), temp(dbItem.id, other2, "reports", 60, 0, 2), temp(cloudItem.id, svc, "arn:example:role/orders", 15, 3, 1)),
		13: byBoth(m{1: payItem.id, 2: svc, 3: a{a{"GET", "api.pay.example", "/v1/", 1}, a{"POST", "api.pay.example", "/v1/refunds", 2}, a{"POST", "api.pay.example", "/v1/notes", 1}, a{"GET", "api.pay.example", "/v1/balance", 2}}, 4: a{1, "API key", "authorization", "Bearer "}, 5: a{"pay-version"}},
			m{1: crmItem.id, 2: other2, 3: a{a{"GET", "crm.example", "/people/", 1}}, 4: a{2, "User name", "Password"}}),
		14: sorted(a{m{1: askRefund, 2: svc, 3: refund, 4: "The customer was charged twice.", 5: now, 6: now + 120}, m{1: askSign, 2: other2, 3: toSign, 4: "", 5: now, 6: now + 120}}),
	}
	serviceVault := forge("services", contents{control: serviceControl, more: []stored{apiKey, signItem, wrapItem, dbItem, cloudItem, payItem, crmItem}})
	saidYes := with(with(controlBody, serviceControl), m{
		5: append(append(a{}, serviceControl[5].(a)...), m{1: 5, 2: askRefund, 3: svc, 4: payItem.id, 5: 13, 6: hash("request", refund), 7: now + 60, 8: 4, 9: 1, 10: epoch + 1}),
		9: 6, 14: a{m{1: askSign, 2: other2, 3: toSign, 4: "", 5: now, 6: now + 120}}})
	agreed := forge("request approved", contents{after: &serviceVault, control: saidYes})
	call := func(result, name, method, url string, headers a, body string) map[string]any {
		hs := [][]string{}
		for _, h := range headers {
			hs = append(hs, []string{h.(a)[0].(string), h.(a)[1].(string)})
		}
		return map[string]any{"name": name, "result": result, "method": method, "url": url, "headers": hs, "body": b(body)}
	}
	pay, bare := "https://api.pay.example", a{}
	calls := []map[string]any{
		call("send", "listed request", "GET", pay+"/v1/payments?limit=3&after=%2Fx", a{a{"accept", "application/json"}, a{"pay-version", "2026-01-01"}}, ""),
		call("send", "listed request with a body", "POST", pay+"/v1/notes", a{a{"content-type", "text/bare"}}, "made up"),
		call("ask", "request that needs a yes", "POST", pay+"/v1/refunds", bare, "{}"),
		call("ask", "exception under a wider row", "GET", pay+"/v1/balance", bare, ""),
		call("ask", "exception in other capitals", "GET", pay+"/v1/Balance", bare, ""),
		call("ask", "exception with a slash at the end", "GET", pay+"/v1/balance/", bare, ""),
		call("denied", "another method", "POST", pay+"/v1/payments", bare, ""),
		call("denied", "another path", "GET", pay+"/v2/payments", bare, ""),
		call("denied", "path above the listed one", "GET", pay+"/v1", bare, ""),
		call("denied", "path below an exact one", "POST", pay+"/v1/notes/1", bare, ""),
		call("denied", "another website", "GET", "https://evil.example/v1/payments", bare, ""),
		call("denied", "website that begins the same", "GET", pay+".evil.example/v1/payments", bare, ""),
		call("denied", "header that isn't listed", "GET", pay+"/v1/payments", a{a{"pay-account", "7"}}, ""),
		call("invalid", "no https", "GET", "http://api.pay.example/v1/payments", bare, ""),
		call("invalid", "port", "GET", pay+":8443/v1/payments", bare, ""),
		call("invalid", "website behind a name", "GET", "https://api.pay.example@evil.example/v1/payments", bare, ""),
		call("invalid", "capitals in the host", "GET", "https://API.pay.example/v1/payments", bare, ""),
		call("invalid", "fragment", "GET", pay+"/v1/payments#x", bare, ""),
		call("invalid", "way up", "GET", pay+"/v1/../v2/payments", bare, ""),
		call("invalid", "way up with a parameter", "GET", pay+"/v1/..;/v2/payments", bare, ""),
		call("invalid", "way up in percent form", "GET", pay+"/v1/%2e%2e/v2/payments", bare, ""),
		call("invalid", "letter in percent form", "GET", pay+"/v1/%62alance", bare, ""),
		call("invalid", "percent in percent form", "GET", pay+"/v1/%2562alance", bare, ""),
		call("invalid", "backslash", "GET", pay+"/v1/\\..\\v2", bare, ""),
		call("invalid", "two slashes", "GET", pay+"/v1//payments", bare, ""),
		call("invalid", "line break in the address", "GET", pay+"/v1/x\r\nhost: evil.example", bare, ""),
		call("invalid", "unknown method", "CONNECT", pay+"/v1/payments", bare, ""),
		call("invalid", "body with GET", "GET", pay+"/v1/payments", bare, "x"),
		call("invalid", "its own login", "GET", pay+"/v1/payments", a{a{"authorization", "Bearer x"}}, ""),
		call("invalid", "another method in a header", "GET", pay+"/v1/payments", a{a{"x-http-method-override", "DELETE"}}, ""),
		call("invalid", "line break in a header", "GET", pay+"/v1/payments", a{a{"accept", "a\r\ncookie: x"}}, ""),
		call("invalid", "headers in the wrong order", "GET", pay+"/v1/payments", a{a{"range", "bytes=0-9"}, a{"accept", "a"}}, ""),
	}
	std, web := base64.StdEncoding, base64.RawURLEncoding
	inside := func(e *base64.Encoding, before, after string) []string { // a longer text in base64, and the same with the secret taken out
		x, from := e.EncodeToString(b(before+paySecret+after)), (len(before)*8+5)/6
		return []string{x, x[:from] + "[removed]" + x[(len(before)+len(paySecret))*8/6:]}
	}
	echoes := [][]string{{`{"error":"bad key ` + paySecret + `"}`, `{"error":"bad key [removed]"}`}, {"you sent Bearer " + paySecret + ".", "you sent [removed]."}, {paySecret + paySecret, "[removed][removed]"},
		{fmt.Sprintf("%x", paySecret), "[removed]"}, {fmt.Sprintf("a %X b", paySecret), "a [removed] b"}, {"key=synthetic%2Fpay%2Bkey-1&x", "key=[removed]&x"}, {"key=synthetic%2fpay%2bkey-1", "key=[removed]"},
		{`{"key":"synthetic\/pay+key-1"}`, `{"key":"[removed]"}`}, {`{"key":"synthetic\u002fpay\u002Bkey-1"}`, `{"key":"[removed]"}`}, {"<b>synthetic&#x2F;pay&#43;key-1</b>", "<b>[removed]</b>"}, {"%73ynthetic%2Fpay+key%2D1", "[removed]"}, {"%73%79nthetic%5C/pay+key-1", "%73%79nthetic%5C/pay+key-1"},
		inside(std, "", "zz"), inside(std, "x", "yz"), inside(std, "xy", "z"), inside(web, "x", ""), {"synthetic/pay+key", "synthetic/pay+key"}, {"", ""}}
	stoppedControl := with(controlBody, serviceControl)
	stoppedControl[3] = append(a{}, stoppedControl[3].(a)...)
	for i, x := range stoppedControl[3].(a) {
		if bytes.Equal(x.(m)[1].(b), svc) {
			stoppedControl[3].(a)[i] = with(x.(m), m{4: 4})
		}
	}
	stopped := forge("service suspended", contents{after: &serviceVault, control: stoppedControl})
	wrapFor2 := func(key, item, context, dk b, name string) b {
		prefix := cat(b("VLTW"), b{1, 0, 1, 0}, item, keyID(key))
		salt := fake("wrapped "+name, 32)
		return cat(prefix, salt, seal(key, "data-key", salt, cat(prefix, hash("context", context)), dk))
	}
	ctxText, plainKey := b("orders/2026"), fake("data key", 32)
	frame := func(kind byte, key b, count uint64, text string) b {
		prefix := cat(b("VLTC"), b{1, kind, 1, 0}, connID, u64(count))
		body := cat(u32(uint32(len(text))), b(text))
		body = append(body, make(b, (1024-len(body)%1024)%1024)...)
		return cat(prefix, seal(key, "frame", u64(count), prefix, body))
	}
	oneSession := newDevice("service session")
	hello := cat(b("VLTC"), b{1, 5, 1, 0}, connID, fake("service nonce", 32), oneSession.kpk)
	hs, hk := encapsulate(oneSession, "service welcome")
	welcome := cat(b("VLTC"), b{1, 6, 1, 0}, connID, fake("host nonce", 32), hk)
	both := kdf(cat(connKey, hs), "service", digest(cat(hello, welcome)), 64)
	badValue := func(name string, kind int, v a) vaultWith {
		x := kept("Bad key", "item bad", a{}, a{v})
		x.kind = kind
		return forge(name, contents{more: []stored{x}})
	}
	badRule := func(name string, changes m) vaultWith {
		return forge(name, contents{control: m{13: a{with(m{1: login.id, 2: svc, 3: a{a{"GET", "a.example", "/", 1}}, 4: a{1, "Password", "authorization", ""}}, changes)}}})
	}
	badAsk := func(name string, changes m) vaultWith {
		return forge(name, contents{control: m{14: a{with(m{1: askSign, 2: svc, 3: toSign, 4: "", 5: now, 6: now + 60}, changes)}}})
	}
	services := map[string]any{"approved": agreed, "calls": calls, "echoes": echoes, "asks": map[string]b{"refund": askRefund, "sign": askSign}, "vault": serviceVault, "suspended": stopped, "code": svcCode, "programDigest": program, "measurement": measured, "app": svc, "nonce": releaseNonce,
		"items":  map[string]b{"mail": apiKey.id, "signing": signItem.id, "wrapping": wrapItem.id, "database": dbItem.id, "cloud": cloudItem.id, "payments": payItem.id, "customers": crmItem.id},
		"logins": map[string]string{"running": loginName(dbItem.id, svc, now+60, "running"), "over": loginName(dbItem.id, svc, now, "over"), "closed": loginName(dbItem.id, other2, now+60, "closed"), "elsewhere": loginName(dbItem.id, fake("unknown app", 32), now+60, "elsewhere"), "oldElsewhere": loginName(dbItem.id, fake("unknown app", 32), now-1, "old elsewhere")}, "kemSeed": oneSession.kseed, "hello": hello, "welcome": welcome,
		"request": frame(7, both[:32], 1, `{"op":"status"}`), "answer": frame(8, both[32:], 1, `{"ok":true,"locked":false}`),
		"publicKey": must(x509.MarshalPKIXPublicKey(ed25519.NewKeyFromSeed(fake("signing key 2", 32)).Public())),
		"context":   ctxText, "dataKey": plainKey, "wrapped": wrapFor2(wrapKey, wrapItem.id, ctxText, plainKey, "new"), "wrappedOld": wrapFor2(oldWrap, wrapItem.id, ctxText, plainKey, "old"),
		"wrappedOther": wrapFor2(wrapKey, signItem.id, ctxText, plainKey, "other"),
		"refused": []vaultWith{badValue("signing key that isn't a key", 2, a{2, 6, "Key", fake("noise", 48)}), badValue("wrapping key of another size", 2, a{2, 7, "Key", fake("short", 16)}),
			badValue("signing key in a note", 4, a{2, 6, "Key", signKey}), forge("rotation without a time between changes", contents{control: m{11: a{m{1: login.id, 2: "Password", 3: 0, 4: now}}}}),
			forge("rotation listed twice", contents{control: m{11: a{m{1: login.id, 2: "Password", 3: 1, 4: now}, m{1: login.id, 2: "Password", 3: 1, 4: now}}}}),
			forge("temporary logins for longer than a day", contents{control: m{12: a{temp(login.id, svc, "x", 1441, 1, 2)}}}), forge("temporary logins without a role", contents{control: m{12: a{temp(login.id, svc, "", 60, 1, 2)}}}),
			forge("temporary logins listed twice", contents{control: m{12: a{temp(login.id, svc, "x", 60, 1, 2), temp(login.id, svc, "y", 60, 1, 2)}}}), forge("temporary logins that nobody ends", contents{control: m{12: a{temp(login.id, svc, "x", 60, 1, 3)}}}),
			badRule("rule for requests without a row", m{3: a{}}), badRule("rule for an unknown method", m{3: a{a{"TRACE", "a.example", "/", 1}}}), badRule("rule with an unknown way", m{3: a{a{"GET", "a.example", "/", 3}}}), badRule("rule for a path with a way up", m{3: a{a{"GET", "a.example", "/v1/../", 1}}}),
			badRule("secret in the host header", m{4: a{1, "Password", "host", ""}}), badRule("rule that lets a program set a cookie", m{5: a{"cookie"}}),
			badAsk("open request for too long", m{6: now + 1441}), badAsk("open request that isn't a request", m{3: enc(a{"public", login.id, b{}, b{}})}), badAsk("open request that is too large", m{3: enc(a{"sign", login.id, make(b, 8200), b{}})}), badAsk("open web request without its contents", m{3: enc(a{"call", login.id, enc(a{"GET", "https://bank.example/", a{}}), b{}})}), badAsk("open request with a hidden login", m{3: enc(a{"call", login.id, requestOf("GET", "https://bank.example/", a{a{"cookie", "x"}}, ""), b{}})})}}
	contentsAccepted := []vaultWith{
		forge("a changed login", contents{item: m{7: now + 1}}),
		forge("one-time code", contents{item: codeItem(a{1, 6, 30, b("12345678901234567890")})}),
		forge("a store that isn't in use yet", contents{control: m{10: placesWith(m{1: fake("provider 4", 32), 2: 2, 3: 7, 4: "https://s3.example/bucket/vault"})}}),
		forge("a new field that this version doesn't know", contents{item: m{70: "later"}, control: m{64: 1}}),
	}
	// A vault for a host: two applications, permissions that are in force, and
	// others that ended for one reason each.
	suspended := fake("suspended application", 32)
	stands := func(name string, changes m) m {
		return with(with(controlBody[4].(a)[0].(m), m{1: fake("permission "+name, 32), 9: epoch + 1}), changes)
	}
	once := func(number int, changes m) m {
		return with(with(controlBody[5].(a)[0].(m), m{1: number, 2: fake(fmt.Sprint("approval nonce ", number), 32), 10: epoch + 1}), changes)
	}
	hosts := forge("applications", contents{control: m{
		3: sorted(a{controlBody[3].(a)[0], m{1: suspended, 2: "Old report", 3: digest(b("old report")), 4: 4, 5: 1}}),
		4: sorted(a{stands("in force", nil), stands("limited", m{4: 1, 6: 2}), stands("before an edit", m{4: 2, 7: 0}), stands("before a restart", m{4: 5, 8: 0}),
			stands("before a change of devices", m{4: 6, 9: epoch}), stands("suspended", m{2: suspended})}),
		5: a{once(2, nil), once(3, m{10: epoch}), once(4, m{4: login.id, 5: 3})},
		9: 5}})
	// Each looks right alone. Only a device that saw the list before can tell.
	placesRefused := []vaultWith{
		forge("store in use at another address", contents{control: m{10: placesWith(storeAt(m{4: "https://evil.example/vault.git"}))}}),
		forge("store in use with another type", contents{control: m{10: placesWith(storeAt(m{3: 1}))}}),
		forge("store that became a mirror", contents{control: m{10: placesWith(storeAt(m{2: 3}))}}),
		forge("store in use left out", contents{control: m{10: placesWith(m{1: p1})}}),
		forge("register left out", contents{control: m{10: placesWith(m{1: register})}}),
	}
	// A third page of the log. Its signature and its box are right.
	withLog := func(name string, changes m, c contents) vaultWith {
		page := enc(with(m{1: vault, 2: d1.id, 3: 3, 4: hash("log", pages[1]), 5: a{a{now, 10, login.id, b{}, 2}}, 6: 4}, changes))
		x := box(activity, key("activity"), vault, d1.id, 3, enc(m{1: page, 2: d1.sign("activity", page), 3: digest(logBox)}))
		c.cover = with(c.cover, m{6: a{a{d1.id, 3, digest(x)}}})
		out := forge(name, c)
		out.Boxes = append([]b{x}, out.Boxes...)
		return out
	}
	logged := func(name string, changes m) vaultWith { return withLog(name, changes, contents{}) }
	// Change only the book name. Both item IDs and item links must survive.
	renameLogin := func(name string) vaultWith {
		rows := a{}
		for _, row := range books[string(personal)] {
			e := row.(m)
			if bytes.Equal(e[1].(b), login.id) {
				e = with(e, m{2: name})
			}
			rows = append(rows, e)
		}
		k := kdf(lockerKey[string(personal)], "book", cat(vault, personal), 32)
		x := box(book, k, vault, personal, 6, enc(m{1: personal, 2: rows}))
		lockers := a{}
		for _, row := range coverBody[3].(a) {
			l := row.(m)
			if bytes.Equal(l[1].(b), personal) {
				l = with(l, m{3: a{digest(x), 6}})
			}
			lockers = append(lockers, l)
		}
		v := withLog(name, nil, contents{cover: m{3: lockers}})
		v.Boxes = append([]b{x}, v.Boxes...)
		return v
	}
	duplicateNames := []vaultWith{renameLogin(secret.name), renameLogin(handle.name)}
	// One valid secret-only save in a vault that also contains passkeys and files.
	mixed := withLog("edit one application secret", m{5: a{a{now + 100, 10, secret.id, b{}, 2}}}, contents{
		editSecret: true, cover: m{7: now + 100},
		item: m{3: 2, 5: a{a{2, 5, "Current", b("synthetic-db-3")}, secret.values[1]}, 7: now + 100},
	})
	contentsAccepted = slices.Insert(contentsAccepted, 1, logged("next page of the log", nil))
	contentsRefused := []vaultWith{
		forge("place with an unknown role", contents{control: m{10: placesWith(storeAt(m{2: 4}))}}),
		forge("place with an unknown type", contents{control: m{10: placesWith(storeAt(m{3: 9}))}}),
		forge("place without an address", contents{control: m{10: placesWith(storeAt(m{4: ""}))}}),
		forge("one place listed twice", contents{control: m{10: append(a{controlBody[10].(a)[0]}, controlBody[10].(a)...)}}),
		forge("cover sheet that follows another one", contents{cover: m{2: digest(b("unseen cover"))}}),
		forge("cover sheet with another number", contents{cover: m{1: sequence + 9}}),
		forge("item without a date", contents{item: m{7: nil}}),
		forge("passkey listed for another website", contents{item: m{2: 5, 5: nil, 8: passkeyOf(0), 4: a{"evil.example"}}, entry: m{3: 5, 4: a{"evil.example"}}}),
		forge("device listed with someone else's keys", contents{control: m{1: sorted(a{dev(d1, "Laptop"), swapped})}}),
		forge("writer missing from the device list", contents{control: m{1: a{dev(d1, "Laptop")}}}),
		forge("devices in the wrong order", contents{control: m{1: a{ordered[1], ordered[0]}}}),
		forge("application allowed to share items", contents{control: m{4: permission(m{4: 7})}}),
		forge("application allowed to use a passkey", contents{control: m{4: permission(m{3: passkeyItem(0).id})}}),
		forge("folders in a circle", contents{folders: m{1: sorted(a{folder(top, sub), folder(sub, top)})}}),
		forge("folder in a folder that isn't there", contents{folders: m{1: a{folder(sub, fake("no folder", 32))}}}),
		forge("book of another locker", contents{book: m{1: sensitive}}),
		forge("item shown for another website than its own", contents{entry: m{4: a{"evil.example"}}}),
		forge("item shown as another kind", contents{entry: m{3: 4}}),
		forge("item that holds another ID", contents{item: m{1: secret.id}}),
		forge("one item listed twice", contents{bookEntries: a{sorted(books[string(personal)])[0]}}),
		forge("login with a passkey beside its password", contents{item: m{8: passkeyOf(0)}}),
		forge("item without its contents", contents{item: m{5: nil}}),
		forge("item with an unknown field", contents{item: m{20: 1}}),
		forge("item whose website is not text", contents{item: m{4: a{b("bank.example")}}, entry: m{4: a{b("bank.example")}}}),
		forge("login value with an unknown type", contents{item: m{5: a{a{2, 9, "Password", b("made up")}}}}),
		forge("login value without its label", contents{item: m{5: a{a{2, 1, b("made up")}}}}),
		forge("one-time code with an unknown algorithm", contents{item: codeItem(a{4, 6, 30, b("12345678901234567890")})}),
		forge("one-time code with 9 digits", contents{item: codeItem(a{1, 9, 30, b("12345678901234567890")})}),
		forge("one-time code with no period", contents{item: codeItem(a{1, 6, 0, b("12345678901234567890")})}),
		forge("one-time code with a short key", contents{item: codeItem(a{1, 6, 30, b("short")})}),
		forge("application in an unknown phase", contents{control: m{3: a{with(controlBody[3].(a)[0].(m), m{4: 9})}}}),
		forge("retired item with a short ID", contents{control: m{7: a{b(bytes.Repeat(b{1}, 31))}}}),
		logged("log page with a number that was used", m{3: 2}),
		logged("log page of another device", m{2: d2.id}),
		logged("log that hides an opening", m{6: 3}),
		forge("retired items in the wrong order", contents{control: m{7: a{b(bytes.Repeat(b{2}, 32)), b(bytes.Repeat(b{1}, 32))}}}),
		forge("file with a path in its name", contents{item: m{9: a{append(a{fake("bad file", 32), "../notes.txt"}, papers.files[0].(a)[2:]...)}}}),
		forge("file with too few pieces", contents{item: m{9: a{a{fake("bad file", 32), "big.bin", 5_000_000, fake("bad file key", 32), a{digest(b("piece"))}}}}}),
	}

	// Passkeys: sign-ins, sites to refuse, bad items and edits.
	signIns := []any{}
	for i, k := range passkeys {
		x := assertion(k, sites[i], "https://"+sites[i], fake(fmt.Sprint("challenge ", i), 32), i != 1, i != 2)
		x["item"] = "Passkey for " + sites[i]
		if seeds[i] != nil {
			seed := seeds[i][:32]
			if i == 1 { // the person wasn't verified
				seed = seeds[i][32:]
			}
			x["prfInput"], x["prfOutput"] = b("site input"), prf(seed, "site input")
		}
		signIns = append(signIns, x)
	}
	bankItem := m{1: passkeyItem(0).id, 2: 5, 3: 1, 4: a{sites[0]}, 7: now, 8: passkeyOf(0)}
	passkeyWith := func(changes m) m { return with(bankItem, m{8: with(passkeyOf(0), changes)}) }
	withoutUser := passkeyOf(0)
	delete(withoutUser, 3)
	type variant struct {
		Name string `json:"name"`
		Item b      `json:"item"`
	}
	badPasskeys := []variant{
		{"passkey with a password beside it", enc(with(bankItem, m{5: login.values}))},
		{"passkey listed for another site", enc(with(bankItem, m{4: a{"evil.example"}}))},
		{"passkey listed for two sites", enc(with(bankItem, m{4: a{sites[0], "evil.example"}}))},
		{"passkey site with a scheme", enc(with(passkeyWith(m{2: "https://bank.example"}), m{4: a{"https://bank.example"}}))},
		{"passkey site in capitals", enc(with(passkeyWith(m{2: "Bank.example"}), m{4: a{"Bank.example"}}))},
		{"passkey site not in ASCII form", enc(with(passkeyWith(m{2: "bücher.example"}), m{4: a{"bücher.example"}}))},
		{"passkey with a short credential ID", enc(passkeyWith(m{1: fake("short", 15)}))},
		{"passkey with a long user handle", enc(passkeyWith(m{3: fake("long", 65)}))},
		{"passkey without a user handle", enc(with(bankItem, m{8: withoutUser}))},
		{"passkey with one PRF seed", enc(passkeyWith(m{7: oneSeed}))},
		{"passkey with a key type not listed", enc(passkeyWith(m{4: ecPasskey("other curve", elliptic.P384(), 48).pkcs8}))},
		{"passkey with bytes after its key", enc(passkeyWith(m{4: cat(passkeys[0].pkcs8, b{0})}))},
		{"passkey stored as a login", enc(with(bankItem, m{2: 1}))},
		{"passkey with empty small data", enc(passkeyWith(m{8: b{}}))},
		{"passkey with too much small data", enc(passkeyWith(m{8: make(b, 1025)}))},
		{"passkey with too much large data", enc(passkeyWith(m{9: make(b, 32769)}))},
		{"passkey with a payment mark that is false", enc(passkeyWith(m{10: false}))},
	}
	edits := []variant{
		{"new names", enc(passkeyWith(m{5: "samira@bank.example", 6: "Samira"}))},
		{"another site", enc(with(passkeyWith(m{2: "evil.example"}), m{4: a{"evil.example"}}))},
		{"another private key", enc(passkeyWith(m{4: ecPasskey("swapped", elliptic.P256(), 32).pkcs8}))},
		{"another user handle", enc(passkeyWith(m{3: fake("swapped user", 16)}))},
		{"PRF seeds added later", enc(passkeyWith(m{7: seeds[1]}))},
		{"new large data", enc(passkeyWith(m{9: b("synthetic certificate")}))},
		{"small data added later", enc(passkeyWith(m{8: b("late")}))},
		{"payment mark added later", enc(passkeyWith(m{10: true}))},
	}
	// The same passkey with everything a website can store.
	siteData, yes, no := b("synthetic small data"), true, false
	full := passkeyWith(m{8: siteData, 9: bytes.Repeat(b("synthetic certificate "), 1000), 10: true})
	fullEdits := []variant{
		{"new large data", enc(with(full, m{8: with(full[8].(m), m{9: b("another certificate")})}))},
		{"empty large data", enc(with(full, m{8: with(full[8].(m), m{9: b{}})}))},
		{"other small data", enc(with(full, m{8: with(full[8].(m), m{8: b("swapped")})}))},
		{"another website's key", enc(with(full, m{8: with(full[8].(m), m{4: ecPasskey("swapped", elliptic.P256(), 32).pkcs8})}))},
	}
	bankOrigin, shop := "https://"+sites[0], "https://shop.example"
	registrations := []any{}
	for i, k := range passkeys {
		x := registration(k, passkeyOf(i)[1].(b), sites[i], "https://"+sites[i], fake(fmt.Sprint("new challenge ", i), 32), i != 1, i != 2, []*bool{&yes, nil, &no}[i])
		x["item"] = "Passkey for " + sites[i]
		registrations = append(registrations, x)
	}
	payments := []any{
		payment(passkeys[0], sites[0], shop, fake("payment challenge 0", 32), "Shop \"Bücher\" \\ Co", shop, "CAD", "25.00", "Everyday account", "ends in 1234"),
		payment(passkeys[0], sites[0], bankOrigin, fake("payment challenge 1", 32), "", "https://other.example:8443", "JPY", "1200", "Savings", ""),
	}

	// Cards, addresses and documents with standard fields.
	fields := func(kind int, dest a, xs ...string) m {
		values := a{}
		for i := 0; i < len(xs); i += 2 {
			values = append(values, a{2, 8, xs[i], b(xs[i+1])})
		}
		return m{1: fake(fmt.Sprint("item details ", kind), 32), 2: kind, 3: 1, 4: dest, 5: values, 7: now}
	}
	cardWith := func(xs ...string) m { return fields(6, a{}, xs...) }
	noteBeside := cardWith("number", "4111111111111111")
	noteBeside[5] = append(noteBeside[5].(a), a{2, 4, "Note", b("for groceries")})
	previousField := cardWith()
	previousField[5] = a{a{3, 8, "number", b("4111111111111111")}}
	details := []variant{
		{"card", enc(cardWith("number", "4111111111111111", "fullName", "Sam Example", "cardType", "Visa", "verificationNumber", "123", "pin", "0000", "expiryDate", "2030-12", "validFrom", "2026-01"))},
		{"address", enc(fields(7, a{}, "fullName", "Zoë Example", "organization", "Example Co", "streetAddress", "1 Main Street\nUnit 2", "postalCode", "K1A 0B1", "city", "Ottawa", "territory", "ON", "country", "CA", "tel", "+1 613 555 0100", "email", "sam@mail.example"))},
		{"identity document", enc(fields(8, a{}, "documentType", "passport", "documentNumber", "X0000000", "fullName", "Sam Example", "birthDate", "1990-02-28", "issuingCountry", "CA", "expiryDate", "2032-02-29"))},
		{"card for one website, with a note", enc(with(noteBeside, m{4: a{"shop.example"}}))},
		{"card without fields", enc(cardWith())},
	}
	badDetails := []variant{
		{"card number with spaces", enc(cardWith("number", "4111 1111 1111 1111"))},
		{"card with an unknown field", enc(cardWith("cvv", "123"))},
		{"card with the same field twice", enc(cardWith("number", "4111111111111111", "number", "4000000000000002"))},
		{"card that expires on a day", enc(cardWith("expiryDate", "2030-12-31"))},
		{"card that expires in month 13", enc(cardWith("expiryDate", "2030-13"))},
		{"card with an empty field", enc(cardWith("fullName", ""))},
		{"card with a hidden character", enc(cardWith("fullName", "Sam\u202eelpmaxE"))},
		{"card with an old field", enc(previousField)},
		{"address with a country name", enc(fields(7, a{}, "country", "Canada"))},
		{"address with a card number", enc(fields(7, a{}, "number", "4111111111111111"))},
		{"document with a date that doesn't exist", enc(fields(8, a{}, "birthDate", "2026-02-29"))},
		{"document of an unknown type", enc(fields(8, a{}, "documentType", "library-card"))},
		{"login with a standard field", enc(fields(1, a{"bank.example"}, "number", "4111111111111111"))},
	}

	// Files: entries that a dishonest or faulty writer could make.
	fileItem := func(f a) b { return enc(m{1: papers.id, 2: 4, 3: 1, 4: a{}, 5: a{}, 7: now, 9: a{f}}) }
	var scan a
	for _, f := range papers.files {
		if f.(a)[1] == "scan.pdf" {
			scan = f.(a)
		}
	}
	fileWith := func(i int, v any) b {
		f := append(a{}, scan...)
		f[i] = v
		return fileItem(f)
	}
	parts := scan[4].(a)
	badFiles := []variant{
		{"file with a path in its name", fileWith(1, "../scan.pdf")},
		{"file name that reverses its ending", fileWith(1, "scan\u202efdp.exe")},
		{"file over the limit", fileWith(2, 100_000_001)},
		{"file with a missing piece", fileWith(4, parts[:1])},
		{"file with an extra piece", fileWith(4, append(append(a{}, parts...), parts[0]))},
		{"file with its pieces swapped", fileWith(4, a{parts[1], parts[0]})},
		{"file with one piece used twice", fileWith(4, a{parts[0], parts[0]})},
		{"file longer than its pieces", fileWith(2, len(large)+1)},
		{"file shorter than its pieces", fileWith(2, len(large)-1)},
		{"file under another ID", fileWith(0, fake("other file", 32))},
		{"file with the wrong key", fileWith(3, fake("other file key", 32))},
		{"empty file list", enc(m{1: papers.id, 2: 4, 3: 1, 4: a{}, 5: a{}, 7: now, 9: a{}})},
	}
	counts := a{}
	for _, n := range []int{0, 1, room, room + 1, 4 * room, 8*room + 1, 16*room + 1, 32*room + 1, 64*room + 1, 100_000_000} {
		counts = append(counts, a{n, pieceCount(n)})
	}

	// The messages behind that recovery. Person numbers here start at 0.
	var shares, releases []b
	for i, x := range people.people {
		shares = append(shares, people.share(d1, i, card))
		releases = append(releases, people.release(i, x, third, people.held(i), card))
	}
	flipped := append(b{}, people.held(1)...)
	flipped[0] ^= 1
	notice := func(d dealing, x device) b {
		st := enc(m{1: vault, 2: d.digest, 3: third.id, 4: now + 20, 5: now + 20 + 72*60})
		return enc(a{st, x.spk, x.kpk, x.sign("notice", st)})
	}
	peopleRecord := enc(rp)
	personSeeds := []b{}
	for _, x := range people.people {
		personSeeds = append(personSeeds, x.kseed)
	}
	var companyShares, companyReleases []b
	for i, x := range business.people {
		companyShares = append(companyShares, business.share(d1, i, card))
		companyReleases = append(companyReleases, business.release(i, x, third, business.held(i), card))
	}
	wrongPart := business.held(4)
	wrongPart[len(wrongPart)-1] ^= 1

	// After a device is shut out, a locker with an extra lock is marked until it gets new keys.
	extra2, sensitiveKey2, salt2 := fake("extra secret 2", 32), fake("sensitive locker key 2", 32), fake("slot salt 2", 32)
	slot2 := cat(salt2, seal(extra2, "slot", salt2, cat(vault, sensitive), sensitiveKey2))
	bookOf := func(k b, version uint64) b {
		return box(book, kdf(k, "book", cat(vault, sensitive), 32), vault, sensitive, version, enc(m{1: sensitive, 2: a{}}))
	}
	link2, link3, linkNew := a{digest(bookOf(sensitiveKey, 2)), 2}, a{digest(bookOf(sensitiveKey, 3)), 3}, a{digest(bookOf(sensitiveKey2, 3)), 3}
	lockerWith := func(book a, slot b, marked bool) b {
		x := m{1: sensitive, 2: "Sensitive", 3: book, 4: slot}
		if marked {
			x[5] = true
		}
		return enc(a{x})
	}
	lockStep := func(name string, shut bool, before, after b) map[string]any {
		return map[string]any{"name": name, "shutOut": shut, "before": before, "after": after}
	}
	plain, marked, renewed := lockerWith(link2, slot, false), lockerWith(link2, slot, true), lockerWith(linkNew, slot2, false)
	newActivity := kdf(newRoot, "activity", vault, 32)
	forged := append([]b{}, enc(m{1: vault, 2: d1.id, 3: 1, 5: a{}, 6: 1}), pages[1])

	writer := func(d device) map[string]b {
		return map[string]b{"id": d.id, "signingSeed": d.sseed, "signingKey": d.spk, "kemKey": d.kpk, "kemSeed": d.kseed}
	}
	badUnlock := func(name string, method byte, mem, passes, lanes uint32, password string) map[string]any {
		return map[string]any{"name": name, "password": password, "box": unlockBox(method, vault, d1.id, zero, usalt, mem, passes, lanes, password, chip, root)}
	}
	oddHalves := func(name string, one, two byte) map[string]any {
		x := make(b, 32)
		for i := range root {
			x[i] = root[i] ^ padBytes[i]
		}
		return map[string]any{"name": name, "halves": []string{half(1, one, kitID, padBytes), half(1, two, kitID, x)}}
	}
	out := map[string]any{
		"hosts":        map[string]any{"vault": hosts, "app": app, "measurement": digest(b("synthetic build")), "suspended": suspended, "suspendedMeasurement": digest(b("old report"))},
		"startRefused": startRefused, "mixedSave": mixed, "duplicateNames": duplicateNames, "contentsAccepted": contentsAccepted, "contentsRefused": contentsRefused, "placesRefused": placesRefused, "services": services,
		"readers": map[string]any{"accepted": readersAccepted, "refused": readersRefused, "reader": writer(screen)},
		"sharing": map[string]any{"vault": sharingVault, "refused": sharingRefused, "me": writer(sam), "friend": writer(ann), "stranger": writer(eve),
			"card": cardOf(ann, ann, "Ann"), "cardSwapped": cardOf(eve, eve, "Ann"), "cardSignedByOther": cardOf(ann, eve, "Ann"),
			"item": parcel("item", letterOf{}), "ended": parcel("ended", letterOf{changes: ended}), "keysChanged": parcel("changed", letterOf{changes: changed}),
			"lettersRefused": lettersRefused, "replies": replies}, "providers": map[string]any{"first": p1, "third": p3},
		"unlockRefused": []any{badUnlock("too little memory", 1, 1024, 3, 1, password), badUnlock("too few passes", 1, 65536, 1, 1, password),
			badUnlock("device only, with password settings", 2, 65536, 3, 1, "")},
		"kitRefused": []any{oddHalves("share numbers 1 and 3", 1, 3), oddHalves("share numbers 0 and 1", 0, 1)},
		// The private halves of every key in the owner record, for making changes.
		"keys": map[string]any{"owner": writer(owner), "second": writer(second), "operator": writer(operator), "recovery": writer(recovery),
			"spare": writer(spare), "newRecovery": writer(newRecovery), "joiner": writer(joiner), "friend": writer(friend), "relay": writer(relay),
			"people": []any{writer(alex), writer(blair), writer(casey)}, "witnesses": []any{writer(witnesses[0]), writer(witnesses[1]), writer(witnesses[2]), writer(witnesses[3])}},
		"writers": map[string]any{"laptop": writer(d1), "phone": writer(d2), "removed": writer(removed)},
		"logs":    map[string]any{"root": newRoot, "device": d1.id, "key": d1.spk, "resealed": sealLog(newActivity, pages...), "changed": sealLog(newActivity, forged...)},
		"locks": map[string]any{"locker": sensitive, "oldExtra": extra, "newExtra": extra2, "oldKey": sensitiveKey, "slot": slot2, "book": bookOf(sensitiveKey2, 3),
			"accepted": []any{lockStep("marked when a device is shut out", true, plain, marked), lockStep("renewed in the same change", true, plain, renewed),
				lockStep("stays marked while closed", false, marked, marked), lockStep("renewed later", false, marked, renewed), lockStep("ordinary save", false, plain, lockerWith(link3, slot, false))},
			"refused": []any{lockStep("not marked when a device is shut out", true, plain, plain), lockStep("mark removed without new keys", false, marked, plain),
				lockStep("saved while still marked", false, marked, lockerWith(link3, slot, true)), lockStep("new slot but the old book", false, marked, lockerWith(link2, slot2, false))}},
		"business": map[string]any{"dealing": business.bytes, "record": enc(rb), "shares": companyShares, "releases": companyReleases,
			"people":       []any{writer(business.people[0]), writer(business.people[1]), writer(business.people[2]), writer(business.people[3]), writer(business.people[4])},
			"notice":       notice(business, evan),
			"falsePart":    business.release(4, business.people[4], third, wrongPart, card),
			"otherDealing": nextBusiness.release(1, nextBusiness.people[1], third, nextBusiness.held(1), card)},
		"people": map[string]any{"dealing": people.bytes, "seeds": personSeeds, "shares": shares, "senderID": d1.id, "releases": releases,
			"newDevice": map[string]b{"id": third.id, "seed": third.kseed}, "record": peopleRecord,
			"receipt": enc(a{people.digest, alex.spk, alex.kpk, alex.sign("receipt", people.digest)}),
			"notice":  notice(people, alex), "strangerNotice": notice(people, friend), "oldNotice": notice(nextPeople, alex),
			"falsePart":    people.release(1, people.people[1], third, flipped, card),
			"otherPerson":  people.release(1, people.people[2], third, people.held(1), card),
			"otherDealing": nextPeople.release(1, nextPeople.people[1], third, nextPeople.held(1), card),
			"otherDevice":  people.release(1, people.people[1], friend, people.held(1), card)},
		"notice": "Public synthetic test data for spec/format.md. Never use these secrets.",
		"vault":  vault, "root": root, "lockers": map[string]b{"personal": personal, "sensitive": sensitive},
		"extraSecret": extra, "store": store, "registerID": register,
		"register": cat(u64(57), tip(number, e42)), "accepted": tip(number-2, first), "acceptedRecord": enc(r40),
		"fork": map[string]any{"box": fork, "tip": tip(number, fork)}, "nextAccepted": accepted, "nextRefused": refused,
		"away": map[string]any{"steps": away.Steps, "wrongRoot": entryBox(newRoot, vault, number+1, last, badHandover),
			"desktop": map[string]b{"id": d2.id, "seed": d2.kseed}, "phone": map[string]b{"id": d1.id, "seed": d1.kseed},
			"stolen": map[string]b{"id": joiner.id, "seed": joiner.kseed}},
		"chainsAccepted": chainsAccepted, "chainsRefused": chainsRefused,
		"witness": map[string]any{"group": hash("witnesses", group)[:32], "certificate": vote(57, witnesses[:3]...),
			"tooFew": vote(57, witnesses[:2]...), "repeated": vote(57, witnesses[0], witnesses[1], witnesses[1]),
			"stranger": vote(57, witnesses[0], witnesses[1], owner)},
		"locationCard": card,
		"round": map[string]any{"channelKey": channel, "memberKey": members[0], "relayKey": relay.spk, "group": fake("group", 32),
			"contribution": contribution, "publication": publication},
		"unlock":      map[string]any{"password": password, "deviceSecret": chip, "box": unlock},
		"extraUnlock": map[string]any{"deviceSecret": fake("security key", 32), "box": extraUnlock},
		"kit":         kit, "lockKit": lockKit, "mixedHalf": mixedHalf, "oldLockKit": oldLockKit,
		"delivery": map[string]any{"message": delivery, "recipientSeed": friend.kseed, "recipientKey": friend.kpk, "senderKey": d1.spk, "otherKey": d2.spk, "zeroX25519": zeroX, "withoutX25519": noX, "swappedItem": swappedItem},
		"pairing":  map[string]any{"message": pairing, "deviceSeed": d2.kseed, "pairingSecret": qr, "sponsorID": d1.id, "deviceID": d2.id, "otherSponsor": otherSponsor},
		"expected": map[string]any{"rootCommitment": commitment, "recordDigest": hash("record", enc(r42)), "deviceID": d1.id,
			"coverKey": key("cover"), "password": "synthetic-password-2", "handle": "key-1", "dataKey": dataKey,
			"itemVersion": login.version, "itemID": login.id},
		"details": map[string]any{"good": details, "refuse": badDetails},
		"passkeys": map[string]any{"signIns": signIns, "refuse": badPasskeys, "original": enc(bankItem), "edits": edits, "full": enc(full), "fullEdits": fullEdits, "registrations": registrations, "payments": payments,
			"signInsWithData": []any{assertionWithData(passkeys[0], sites[0], bankOrigin, fake("data challenge 0", 32), siteData), assertionWithData(passkeys[0], sites[0], bankOrigin, fake("data challenge 1", 32), nil)},
			"permission":      enc(a{fake("permission 2", 32), app, passkeyItem(0).id, 4})},
		"files":  map[string]any{"refuse": badFiles, "counts": enc(counts), "digests": map[string]b{"notes.txt": digest(small), "scan.pdf": digest(large)}},
		"refuse": bad,
	}
	e := json.NewEncoder(os.Stdout)
	e.SetIndent("", " ")
	if err := e.Encode(out); err != nil {
		panic(err)
	}
}
