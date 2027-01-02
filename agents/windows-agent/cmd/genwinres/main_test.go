// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"os"
	"path/filepath"
	"testing"
)

func TestGenerateCOFFResources(t *testing.T) {
	outDir := t.TempDir()
	if err := run("0.3.2", outDir, "all"); err != nil {
		t.Fatalf("run failed: %v", err)
	}

	cases := []struct {
		file      string
		machine   uint16
		relocType uint16
	}{
		{"rsrc_windows_amd64.syso", coffMachineAMD64, relocAMD64Addr32NB},
		{"rsrc_windows_arm64.syso", coffMachineARM64, relocARM64Addr32NB},
	}

	for _, tc := range cases {
		raw, err := os.ReadFile(filepath.Join(outDir, tc.file))
		if err != nil {
			t.Fatalf("read %s: %v", tc.file, err)
		}
		if len(raw) < 100 {
			t.Fatalf("%s unexpectedly small: %d bytes", tc.file, len(raw))
		}
		gotMachine := binary.LittleEndian.Uint16(raw[0:2])
		if gotMachine != tc.machine {
			t.Errorf("%s machine = 0x%x, want 0x%x", tc.file, gotMachine, tc.machine)
		}
		numSec := binary.LittleEndian.Uint16(raw[2:4])
		if numSec != 1 {
			t.Errorf("%s NumberOfSections = %d, want 1", tc.file, numSec)
		}
		rawSize := binary.LittleEndian.Uint32(raw[36:40])
		ptrRaw := binary.LittleEndian.Uint32(raw[40:44])
		ptrReloc := binary.LittleEndian.Uint32(raw[44:48])
		numReloc := binary.LittleEndian.Uint16(raw[52:54])
		if ptrRaw != 60 || numReloc != 4 {
			t.Fatalf("%s unexpected section header: ptrRaw=%d numReloc=%d", tc.file, ptrRaw, numReloc)
		}
		for i := 0; i < int(numReloc); i++ {
			off := int(ptrReloc) + i*10
			gotReloc := binary.LittleEndian.Uint16(raw[off+8 : off+10])
			if gotReloc != tc.relocType {
				t.Errorf("%s reloc[%d] type = 0x%x, want 0x%x", tc.file, i, gotReloc, tc.relocType)
			}
		}

		rsrc := raw[ptrRaw : ptrRaw+rawSize]
		if !bytes.Contains(rsrc, []byte("\x89PNG\r\n\x1a\n")) {
			t.Errorf("%s missing PNG icon signature", tc.file)
		}
		var sig [4]byte
		binary.LittleEndian.PutUint32(sig[:], 0xFEEF04BD)
		if !bytes.Contains(rsrc, sig[:]) {
			t.Errorf("%s missing VS_FIXEDFILEINFO signature", tc.file)
		}
		for _, expectedStr := range []string{"TechshareVN", "fmp-agent.exe", "Family MCP Parental Control Windows Agent"} {
			needle := utf16BytesNull(expectedStr)
			if !bytes.Contains(rsrc, needle) {
				t.Errorf("%s missing UTF-16LE string %q", tc.file, expectedStr)
			}
		}
	}

	manifest := buildManifest("0.3.2.0")
	var parsed any
	if err := xml.Unmarshal(manifest, &parsed); err != nil {
		t.Fatalf("manifest XML invalid: %v", err)
	}
}
