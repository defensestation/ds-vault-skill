package fixtures

import (
	"fmt"
)

// One round of the activity mode: two members, two slots each.
func round(group, channel b, members []b, relay device, message b) (contribution, publication b) {
	const size, slots, number = 16384, 2, 9
	h := cat(b("VLTP"), b{1, 0, 1, 0}, group, u32(size), u32(slots), u32(uint32(len(members))), u64(number))
	var all []b
	for i, key := range members {
		var mine b
		for j := range slots {
			text := b{}
			if i == 0 && j == 0 {
				text = message
			}
			salt := fake(fmt.Sprintf("slot %d %d", i, j), 32)
			slot := cat(salt, seal(channel, "slot", salt, h, pad(text, size, 48)))
			mine, all = append(mine, slot...), append(all, slot)
		}
		if i == 0 {
			salt := fake("ingress", 32)
			contribution = cat(salt, seal(key, "ingress", salt, h, mine))
		}
	}
	// Fixed order in place of the relay's private shuffle.
	body := cat(all[2], all[1], all[3], all[0])
	return contribution, cat(body, relay.sign("round", cat(h, body)))
}
