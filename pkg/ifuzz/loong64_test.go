// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package ifuzz

import (
	"encoding/binary"
	"math/rand"
	"testing"

	"github.com/google/syzkaller/pkg/ifuzz/iset"
	"github.com/google/syzkaller/pkg/ifuzz/loong64"
)

func TestLoong64DecodeFields(t *testing.T) {
	tests := []struct {
		name   string
		word   uint32
		fields []uint32
	}{
		{name: "add.w", word: 0x00100000 | 3 | 4<<5 | 5<<10, fields: []uint32{3, 4, 5}},
		{name: "addi.w", word: 0x02800000 | 7 | 8<<5 | 0xabc<<10, fields: []uint32{7, 8, 0xabc}},
		{name: "beq", word: 0x58000000 | 9 | 10<<5 | 0x1234<<10, fields: []uint32{9, 10, 0x1234}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			insn, err := loong64.ParseInsn(test.word)
			if err != nil {
				t.Fatalf("parseInsn(%08x): %v", test.word, err)
			}
			if insn.Name != test.name {
				t.Fatalf("decoded name %q, want %q", insn.Name, test.name)
			}
			if len(insn.Operands) != len(test.fields) {
				t.Fatalf("decoded %d fields, want %d", len(insn.Operands), len(test.fields))
			}
			for i, want := range test.fields {
				if insn.Operands[i] != want {
					t.Errorf("field %d = %x, want %x", i, insn.Operands[i], want)
				}
			}
		})
	}
}

func TestLoong64EncodeFields(t *testing.T) {
	insnset := iset.Arches[iset.ArchLoong64]
	insns := insnset.GetInsns(iset.ModeLong64, iset.TypeUser)
	if len(insns) == 0 {
		t.Fatal("no loong64 user instructions")
	}
	r := rand.New(rand.NewSource(1))
	cfg := &iset.Config{Arch: iset.ArchLoong64, Mode: iset.ModeLong64}
	for _, genericInsn := range insns {
		insn := genericInsn.(*loong64.Insn)
		seen := make(map[uint32]bool)
		for range 16 {
			text := insn.Encode(cfg, r)
			if len(text) != 4 {
				t.Fatalf("%s encoded to %d bytes", insn.Name, len(text))
			}
			word := binary.LittleEndian.Uint32(text)
			if word&insn.OpcodeMask != insn.Opcode {
				t.Fatalf("%s changed opcode bits: %08x", insn.Name, word)
			}
			if _, err := loong64.ParseInsn(word); err != nil {
				t.Fatalf("%s generated undecodable word %08x: %v", insn.Name, word, err)
			}
			seen[word] = true
		}
		if len(insn.Fields) != 0 && len(seen) == 1 {
			t.Errorf("%s did not randomize its fields", insn.Name)
		}
	}
}
