// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

// Command genwinres generates pure-Go Windows PE resource COFF objects (.syso)
// embedding a Clean-Room geometric TechshareVN shield icon (RT_ICON/RT_GROUP_ICON),
// VS_VERSIONINFO metadata (RT_VERSION), and an XML application manifest (RT_MANIFEST)
// for both amd64 and arm64 — with ZERO third-party dependencies.
package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf16"
)

const (
	coffMachineAMD64 = 0x8664
	coffMachineARM64 = 0xAA64

	relocAMD64Addr32NB = 0x0003
	relocARM64Addr32NB = 0x0002

	rtIcon      = 3
	rtGroupIcon = 14
	rtVersion   = 16
	rtManifest  = 24

	langENU = 0x0409
)

type rsrcEntry struct {
	typeID uint32
	data   []byte
}

func main() {
	verFlag := flag.String("version", "0.3.2", "Semantic version to embed (e.g. 0.3.2)")
	outFlag := flag.String("out", ".", "Output directory for rsrc_windows_*.syso files")
	archFlag := flag.String("arch", "all", "Target architecture: all, amd64, or arm64")
	flag.Parse()

	if err := run(*verFlag, *outFlag, *archFlag); err != nil {
		fmt.Fprintf(os.Stderr, "genwinres failed: %v\n", err)
		os.Exit(1)
	}
}

func run(ver, outDir, arch string) error {
	maj, min, pat, err := parseCoreVersion(ver)
	if err != nil {
		return err
	}
	cleanVer := strings.TrimPrefix(strings.TrimSpace(ver), "v")
	quadVer := fmt.Sprintf("%d.%d.%d.0", maj, min, pat)

	iconPNG, err := renderShieldIconPNG(256)
	if err != nil {
		return fmt.Errorf("render icon: %w", err)
	}
	groupIcon := buildGroupIconDir(256, 256, uint32(len(iconPNG)), 1)
	versionBlob := buildVersionInfo(maj, min, pat, quadVer, cleanVer)
	manifestBlob := buildManifest(quadVer)

	entries := []rsrcEntry{
		{typeID: rtIcon, data: iconPNG},
		{typeID: rtGroupIcon, data: groupIcon},
		{typeID: rtVersion, data: versionBlob},
		{typeID: rtManifest, data: manifestBlob},
	}

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}

	type target struct {
		name      string
		machine   uint16
		relocType uint16
	}
	var targets []target
	switch strings.ToLower(strings.TrimSpace(arch)) {
	case "all":
		targets = []target{
			{"amd64", coffMachineAMD64, relocAMD64Addr32NB},
			{"arm64", coffMachineARM64, relocARM64Addr32NB},
		}
	case "amd64":
		targets = []target{{"amd64", coffMachineAMD64, relocAMD64Addr32NB}}
	case "arm64":
		targets = []target{{"arm64", coffMachineARM64, relocARM64Addr32NB}}
	default:
		return fmt.Errorf("unsupported -arch %q (expected all, amd64, or arm64)", arch)
	}

	for _, t := range targets {
		obj := buildCOFF(t.machine, t.relocType, entries)
		outPath := filepath.Join(outDir, fmt.Sprintf("rsrc_windows_%s.syso", t.name))
		if err := os.WriteFile(outPath, obj, 0o644); err != nil {
			return err
		}
		fmt.Printf("generated %s (%d bytes)\n", outPath, len(obj))
	}
	return nil
}

func parseCoreVersion(raw string) (uint16, uint16, uint16, error) {
	s := strings.TrimPrefix(strings.TrimSpace(raw), "v")
	if idx := strings.IndexAny(s, "-+"); idx >= 0 {
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	if len(parts) < 3 {
		return 0, 0, 0, fmt.Errorf("invalid semantic version %q", raw)
	}
	nums := make([]uint16, 3)
	for i := 0; i < 3; i++ {
		v, err := strconv.Atoi(parts[i])
		if err != nil || v < 0 || v > 65535 {
			return 0, 0, 0, fmt.Errorf("invalid version number %q in %q", parts[i], raw)
		}
		nums[i] = uint16(v)
	}
	return nums[0], nums[1], nums[2], nil
}

// renderShieldIconPNG renders a crisp Clean-Room TechshareVN Teal shield + white house emblem.
func renderShieldIconPNG(size int) ([]byte, error) {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	fSize := float64(size)

	outerCol := color.NRGBA{R: 0x0F, G: 0x5C, B: 0x54, A: 0xFF} // #0F5C54
	innerTop := color.NRGBA{R: 0x15, G: 0x7A, B: 0x6E, A: 0xFF} // #157A6E
	innerBot := color.NRGBA{R: 0x0D, G: 0x4A, B: 0x44, A: 0xFF} // #0D4A44
	trimCol := color.NRGBA{R: 0xD9, G: 0xF3, B: 0xEC, A: 0xFF}  // #D9F3EC
	whiteCol := color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF}

	for y := 0; y < size; y++ {
		ny := (float64(y) + 0.5) / fSize
		for x := 0; x < size; x++ {
			nx := (float64(x) + 0.5) / fSize
			dx := math.Abs(nx - 0.5)

			// Outer shield contour (normalized coords)
			inOuter := inShield(dx, ny, 0.42, 0.08, 0.92)
			if !inOuter {
				continue
			}

			if !inShield(dx, ny, 0.37, 0.13, 0.87) {
				// Subtle mint outer ring highlights inside outer teal border
				if inShield(dx, ny, 0.395, 0.105, 0.895) {
					img.SetNRGBA(x, y, trimCol)
				} else {
					img.SetNRGBA(x, y, outerCol)
				}
				continue
			}

			// Inner vertical teal gradient
			t := math.Max(0, math.Min(1, (ny-0.13)/0.74))
			col := color.NRGBA{
				R: uint8(float64(innerTop.R)*(1-t) + float64(innerBot.R)*t),
				G: uint8(float64(innerTop.G)*(1-t) + float64(innerBot.G)*t),
				B: uint8(float64(innerTop.B)*(1-t) + float64(innerBot.B)*t),
				A: 0xFF,
			}

			// Crisp white house silhouette inside the shield
			inRoof := ny >= 0.31 && ny <= 0.50 && dx <= (ny-0.31)*1.08+0.025
			inWalls := ny >= 0.49 && ny <= 0.69 && dx <= 0.165
			inDoor := ny >= 0.58 && ny <= 0.69 && dx <= 0.048
			if (inRoof || inWalls) && !inDoor {
				col = whiteCol
			} else if inDoor {
				col = trimCol
			}

			img.SetNRGBA(x, y, col)
		}
	}

	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func inShield(dx, ny, halfWidth, topY, bottomY float64) bool {
	if ny < topY || ny > bottomY {
		return false
	}
	midY := topY + (bottomY-topY)*0.48
	if ny <= midY {
		return dx <= halfWidth
	}
	// Smooth convex taper toward shield tip
	p := (ny - midY) / (bottomY - midY)
	w := halfWidth * math.Sqrt(math.Max(0, 1.0-p*p))
	return dx <= w
}

func buildGroupIconDir(w, h int, pngSize uint32, iconID uint16) []byte {
	var buf bytes.Buffer
	// GRPICONDIR (6 bytes)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0)) // idReserved
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1)) // idType = 1 (icon)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1)) // idCount = 1
	// GRPICONDIRENTRY (14 bytes)
	bw, bh := byte(0), byte(0) // 0 denotes 256px in ICO/GRPICONDIR
	if w < 256 {
		bw = byte(w)
	}
	if h < 256 {
		bh = byte(h)
	}
	buf.WriteByte(bw)
	buf.WriteByte(bh)
	buf.WriteByte(0) // bColorCount
	buf.WriteByte(0) // bReserved
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))  // wPlanes
	_ = binary.Write(&buf, binary.LittleEndian, uint16(32)) // wBitCount
	_ = binary.Write(&buf, binary.LittleEndian, pngSize)    // dwBytesInRes
	_ = binary.Write(&buf, binary.LittleEndian, iconID)     // nID
	return buf.Bytes()
}

func utf16BytesNull(s string) []byte {
	u := utf16.Encode([]rune(s))
	u = append(u, 0)
	b := make([]byte, len(u)*2)
	for i, v := range u {
		binary.LittleEndian.PutUint16(b[i*2:], v)
	}
	return b
}

func pad4(buf *bytes.Buffer) {
	for buf.Len()%4 != 0 {
		buf.WriteByte(0)
	}
}

func buildBlock(key string, wType uint16, value []byte, valueLen uint16, children ...[]byte) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0)) // placeholder wLength
	_ = binary.Write(&buf, binary.LittleEndian, valueLen)
	_ = binary.Write(&buf, binary.LittleEndian, wType)
	buf.Write(utf16BytesNull(key))
	pad4(&buf)
	if len(value) > 0 {
		buf.Write(value)
	}
	for i, ch := range children {
		pad4(&buf)
		buf.Write(ch)
		_ = i
	}
	out := buf.Bytes()
	binary.LittleEndian.PutUint16(out[0:2], uint16(len(out)))
	return out
}

func buildStringEntry(key, value string) []byte {
	valBytes := utf16BytesNull(value)
	// String block wValueLength MUST be in UTF-16 words (including null terminator)!
	valWords := uint16(len(valBytes) / 2)
	return buildBlock(key, 1, valBytes, valWords)
}

func buildVersionInfo(maj, min, pat uint16, quadVer, productVer string) []byte {
	var fixed bytes.Buffer
	ms := (uint32(maj) << 16) | uint32(min)
	ls := uint32(pat) << 16
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0xFEEF04BD)) // dwSignature
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0x00010000)) // dwStrucVersion
	_ = binary.Write(&fixed, binary.LittleEndian, ms)                 // dwFileVersionMS
	_ = binary.Write(&fixed, binary.LittleEndian, ls)                 // dwFileVersionLS
	_ = binary.Write(&fixed, binary.LittleEndian, ms)                 // dwProductVersionMS
	_ = binary.Write(&fixed, binary.LittleEndian, ls)                 // dwProductVersionLS
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0x0000003F)) // dwFileFlagsMask
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0))          // dwFileFlags
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0x00040004)) // VOS_NT_WINDOWS32
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0x00000001)) // VFT_APP
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0))          // dwFileSubtype
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0))          // dwFileDateMS
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0))          // dwFileDateLS
	fixedBytes := fixed.Bytes()                                       // 52 bytes

	pairs := [][2]string{
		{"CompanyName", "TechshareVN"},
		{"FileDescription", "Family MCP Parental Control Windows Agent"},
		{"FileVersion", quadVer},
		{"InternalName", "fmp-agent"},
		{"LegalCopyright", "Copyright (c) 2026 TechshareVN (MIT License)"},
		{"OriginalFilename", "fmp-agent.exe"},
		{"ProductName", "Family MCP Portal Windows Agent"},
		{"ProductVersion", productVer},
	}
	strChildren := make([][]byte, 0, len(pairs))
	for _, p := range pairs {
		strChildren = append(strChildren, buildStringEntry(p[0], p[1]))
	}
	strTable := buildBlock("040904B0", 1, nil, 0, strChildren...)
	strFileInfo := buildBlock("StringFileInfo", 1, nil, 0, strTable)

	var trans bytes.Buffer
	_ = binary.Write(&trans, binary.LittleEndian, uint16(langENU))
	_ = binary.Write(&trans, binary.LittleEndian, uint16(0x04B0)) // UTF-16 codepage
	varEntry := buildBlock("Translation", 0, trans.Bytes(), uint16(trans.Len()))
	varFileInfo := buildBlock("VarFileInfo", 1, nil, 0, varEntry)

	return buildBlock("VS_VERSION_INFO", 0, fixedBytes, uint16(len(fixedBytes)), strFileInfo, varFileInfo)
}

func buildManifest(quadVer string) []byte {
	xml := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="%s" processorArchitecture="*" name="TechshareVN.FamilyMCP.Agent" type="win32"/>
  <description>Family MCP Parental Control Windows Agent</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
    </windowsSettings>
  </application>
</assembly>
`, quadVer)
	return []byte(xml)
}

func writeDirHeader(buf *bytes.Buffer, idEntries uint16) {
	_ = binary.Write(buf, binary.LittleEndian, uint32(0)) // Characteristics
	_ = binary.Write(buf, binary.LittleEndian, uint32(0)) // TimeDateStamp
	_ = binary.Write(buf, binary.LittleEndian, uint16(0)) // MajorVersion
	_ = binary.Write(buf, binary.LittleEndian, uint16(0)) // MinorVersion
	_ = binary.Write(buf, binary.LittleEndian, uint16(0)) // NumberOfNamedEntries
	_ = binary.Write(buf, binary.LittleEndian, idEntries) // NumberOfIdEntries
}

func buildCOFF(machine, relocType uint16, entries []rsrcEntry) []byte {
	n := len(entries)
	rootSize := 16 + n*8
	typeDirsStart := rootSize
	typeDirSize := 16 + 8
	nameDirsStart := typeDirsStart + n*typeDirSize
	nameDirSize := 16 + 8
	dataEntriesStart := nameDirsStart + n*nameDirSize
	dataEntrySize := 16
	payloadsStart := dataEntriesStart + n*dataEntrySize

	var rsrc bytes.Buffer
	// Level 1: Root directory (Types sorted ascending: 3, 14, 16, 24)
	writeDirHeader(&rsrc, uint16(n))
	for i, e := range entries {
		_ = binary.Write(&rsrc, binary.LittleEndian, e.typeID)
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0x80000000|uint32(typeDirsStart+i*typeDirSize)))
	}
	// Level 2: Type -> Name ID 1
	for i := 0; i < n; i++ {
		writeDirHeader(&rsrc, 1)
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(1))
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0x80000000|uint32(nameDirsStart+i*nameDirSize)))
	}
	// Level 3: Name -> Lang ID 0x0409 -> DataEntry
	for i := 0; i < n; i++ {
		writeDirHeader(&rsrc, 1)
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(langENU))
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(dataEntriesStart+i*dataEntrySize))
	}

	// Build payloads and record exact offsets & relocations
	var payloads bytes.Buffer
	relocOffsets := make([]uint32, n)
	for i, e := range entries {
		payloadOffset := uint32(payloadsStart + payloads.Len())
		relocOffsets[i] = uint32(dataEntriesStart + i*dataEntrySize)
		_ = binary.Write(&rsrc, binary.LittleEndian, payloadOffset)     // OffsetToData (relocated via ADDR32NB)
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(len(e.data))) // Size
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0))         // CodePage
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0))         // Reserved
		payloads.Write(e.data)
		pad4(&payloads)
	}
	rsrc.Write(payloads.Bytes())
	rsrcBytes := rsrc.Bytes()

	// COFF file layout: 20-byte file header + 40-byte section header + rsrc + relocs + 1 symbol + 4-byte strtab
	ptrRaw := uint32(60)
	ptrReloc := ptrRaw + uint32(len(rsrcBytes))
	ptrSymTab := ptrReloc + uint32(n*10)

	var out bytes.Buffer
	// COFF Header (20 bytes)
	_ = binary.Write(&out, binary.LittleEndian, machine)
	_ = binary.Write(&out, binary.LittleEndian, uint16(1))      // NumberOfSections
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))      // TimeDateStamp
	_ = binary.Write(&out, binary.LittleEndian, ptrSymTab)      // PointerToSymbolTable
	_ = binary.Write(&out, binary.LittleEndian, uint32(1))      // NumberOfSymbols
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))      // SizeOfOptionalHeader
	_ = binary.Write(&out, binary.LittleEndian, uint16(0x0004)) // IMAGE_FILE_LINE_NUMS_STRIPPED

	// Section Header ".rsrc" (40 bytes)
	var secName [8]byte
	copy(secName[:], ".rsrc")
	out.Write(secName[:])
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))          // VirtualSize
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))          // VirtualAddress
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(rsrcBytes)))
	_ = binary.Write(&out, binary.LittleEndian, ptrRaw)
	_ = binary.Write(&out, binary.LittleEndian, ptrReloc)
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))          // PointerToLineNumbers
	_ = binary.Write(&out, binary.LittleEndian, uint16(n))          // NumberOfRelocations
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))          // NumberOfLineNumbers
	_ = binary.Write(&out, binary.LittleEndian, uint32(0x40000040)) // INITIALIZED_DATA | MEM_READ

	// Raw .rsrc bytes
	out.Write(rsrcBytes)

	// Relocations (n * 10 bytes)
	for _, ro := range relocOffsets {
		_ = binary.Write(&out, binary.LittleEndian, ro)        // VirtualAddress
		_ = binary.Write(&out, binary.LittleEndian, uint32(0)) // SymbolTableIndex (.rsrc)
		_ = binary.Write(&out, binary.LittleEndian, relocType) // Type
	}

	// Symbol table (1 * 18 bytes)
	out.Write(secName[:])
	_ = binary.Write(&out, binary.LittleEndian, uint32(0)) // Value
	_ = binary.Write(&out, binary.LittleEndian, int16(1))  // SectionNumber (1-indexed)
	_ = binary.Write(&out, binary.LittleEndian, uint16(0)) // Type
	out.WriteByte(3)                                       // IMAGE_SYM_CLASS_STATIC
	out.WriteByte(0)                                       // NumberOfAuxSymbols

	// Empty string table (4 bytes)
	_ = binary.Write(&out, binary.LittleEndian, uint32(4))
	return out.Bytes()
}
