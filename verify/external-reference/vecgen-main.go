// Command vecgen writes the consistency proof vectors of RFC 6962 as an
// implementation that is maintained outside this project produces them.
//
// The program is not part of the published repository. It is run once, by the
// maintainer, and what it writes is frozen into the repository as a file of
// reference vectors. The vectors carry the provenance of the implementation that
// produced them, so that a reader can tell where they come from.
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"

	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/merkle/testonly"
)

// The pairs of tree sizes. The first element of a pair is the size of the new
// tree, the second the size of the old tree, which is a prefix of the new one.
var pairs = [][2]uint64{
	{8, 1}, {8, 4}, {8, 7},
	{16, 1}, {16, 2}, {16, 3}, {16, 4}, {16, 5}, {16, 7},
	{16, 8}, {16, 9}, {16, 12}, {16, 15},
	{32, 1}, {32, 16}, {32, 17}, {32, 31},
	{64, 1}, {64, 33}, {64, 63},
}

// The size of the largest tree that is built.
const largest = 64

type vector struct {
	Name      string   `json:"name"`
	FirstSize uint64   `json:"first_size"`
	LastSize  uint64   `json:"last_size"`
	OldRoot   string   `json:"old_root"`
	NewRoot   string   `json:"new_root"`
	Proof     []string `json:"proof"`
}

type output struct {
	LeafPreimageTemplate string   `json:"leaf_preimage_template"`
	TreeSizes            []uint64 `json:"tree_sizes"`
	Vectors              []vector `json:"vectors"`
}

func main() {
	hasher := rfc6962.DefaultHasher
	tree := testonly.New(hasher)
	for index := 0; index < largest; index++ {
		tree.AppendData([]byte(fmt.Sprintf("oceanverify-rfc6962-vector/leaf/%d", index)))
	}

	sizes := []uint64{}
	for size := uint64(1); size <= largest; size++ {
		sizes = append(sizes, size)
	}

	vectors := []vector{}
	for _, pair := range pairs {
		size, first := pair[0], pair[1]
		nodes, err := tree.ConsistencyProof(first, size)
		if err != nil {
			fmt.Fprintf(os.Stderr, "the implementation refused the pair %d, %d: %v\n", first, size, err)
			os.Exit(1)
		}
		oldRoot := tree.HashAt(first)
		newRoot := tree.HashAt(size)

		// The implementation has to accept its own proof. A proof that its own
		// verifier refuses is not a reference of anything.
		if err := proof.VerifyConsistency(hasher, first, size, nodes, oldRoot, newRoot); err != nil {
			fmt.Fprintf(os.Stderr, "the implementation refused its own proof %d, %d: %v\n", first, size, err)
			os.Exit(1)
		}

		items := make([]string, len(nodes))
		for index, node := range nodes {
			items[index] = hex.EncodeToString(node)
		}
		vectors = append(vectors, vector{
			Name:      fmt.Sprintf("tree-%d-proof-from-%d", size, first),
			FirstSize: first,
			LastSize:  size,
			OldRoot:   hex.EncodeToString(oldRoot),
			NewRoot:   hex.EncodeToString(newRoot),
			Proof:     items,
		})
	}

	// Two trees of the same size need no proof at all.
	equal := uint64(16)
	equalRoot := tree.HashAt(equal)
	vectors = append(vectors, vector{
		Name:      fmt.Sprintf("tree-%d-proof-from-%d", equal, equal),
		FirstSize: equal,
		LastSize:  equal,
		OldRoot:   hex.EncodeToString(equalRoot),
		NewRoot:   hex.EncodeToString(equalRoot),
		Proof:     []string{},
	})

	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(output{
		LeafPreimageTemplate: "oceanverify-rfc6962-vector/leaf/<index>",
		TreeSizes:            sizes,
		Vectors:              vectors,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "the vectors could not be written: %v\n", err)
		os.Exit(1)
	}
}
