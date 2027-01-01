package fixtures

import (
	"fmt"
	"math/bits"
)

// The number of pieces, rounded up to three leading binary digits.
const room = 1<<20 - 60

func pieceCount(size int) int {
	n := max(1, (size+room-1)/room)
	step := 1 << max(0, bits.Len(uint(n))-3)
	return (n + step - 1) / step * step
}

// attach seals a file and returns its entry for the item.
func attach(vault b, name string, content b) a {
	id, key, list := fake("file "+name, 32), fake("file key "+name, 32), a{}
	n := pieceCount(len(content))
	for i := range n {
		part := content[min(len(content), i*room):min(len(content), (i+1)*room)]
		if n > 1 { // every piece of a larger file has the full size
			salt, ctx := fake(fmt.Sprintf("salt %s %d", name, i), 32), context(piece, vault, id, uint64(i+1))
			list = append(list, put(cat(header(piece), salt, seal(key, "box", salt, ctx, pad(part, 1<<20, 56)))))
			continue
		}
		list = append(list, put(box(piece, key, vault, id, 1, part)))
	}
	return a{id, name, len(content), key, list}
}
