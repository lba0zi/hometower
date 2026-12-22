package releaseverify

import (
	"bytes"
	"debug/buildinfo"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
)

const module = "github.com/lba0zi/hometower"

type executable struct {
	address func(string) (uint64, bool)
	read    func(uint64, []byte) error
}

func binaryIdentity(data []byte, program, version, commit, goos, goarch string) (*buildinfo.BuildInfo, error) {
	info, err := buildinfo.Read(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	if info.Path != module+"/cmd/"+program {
		return nil, fmt.Errorf("expected command %s, found %s", program, info.Path)
	}
	settings := map[string]string{}
	for _, setting := range info.Settings {
		settings[setting.Key] = setting.Value
	}
	for key, want := range map[string]string{"GOOS": goos, "GOARCH": goarch, "CGO_ENABLED": "0", "-buildmode": "exe", "vcs.revision": commit} {
		// Several Go targets use PIE by default.
		if key == "-buildmode" && settings[key] == "pie" {
			continue
		}
		if settings[key] != want {
			return nil, fmt.Errorf("%s is %q, expected %q", key, settings[key], want)
		}
	}
	exe, err := openExecutable(bytes.NewReader(data), goos, goarch)
	if err != nil {
		return nil, err
	}
	for name, want := range map[string]string{"Version": strings.TrimPrefix(version, "v"), "Stage": version, "Commit": commit} {
		symbol := module + "/internal/buildinfo." + name
		addr, ok := exe.address(symbol)
		if !ok {
			return nil, fmt.Errorf("missing %s string symbol", name)
		}
		var header [16]byte
		if err := exe.read(addr, header[:]); err != nil {
			return nil, err
		}
		// All shipped architectures use 64-bit little-endian Go string headers.
		length := binary.LittleEndian.Uint64(header[8:])
		if length != uint64(len(want)) {
			return nil, fmt.Errorf("%s length does not match %s", name, want)
		}
		value := make([]byte, len(want))
		if err := exe.read(binary.LittleEndian.Uint64(header[:8]), value); err != nil {
			return nil, err
		}
		if string(value) != want {
			return nil, fmt.Errorf("%s is %q, expected %q", name, value, want)
		}
	}
	return info, nil
}

type segment struct {
	addr, size uint64
	reader     io.ReaderAt
}

func openExecutable(r io.ReaderAt, goos, goarch string) (executable, error) {
	var symbols = map[string]uint64{}
	var segments []segment
	switch goos {
	case "linux":
		f, err := elf.NewFile(r)
		if err != nil {
			return executable{}, err
		}
		machine := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}[goarch]
		if f.Machine != machine || f.Class != elf.ELFCLASS64 || f.Data != elf.ELFDATA2LSB || (f.Type != elf.ET_EXEC && f.Type != elf.ET_DYN) {
			return executable{}, fmt.Errorf("expected Linux %s executable", goarch)
		}
		table, err := f.Symbols()
		if err != nil {
			return executable{}, err
		}
		for _, sym := range table {
			symbols[sym.Name] = sym.Value
		}
		for _, prog := range f.Progs {
			if prog.Type == elf.PT_LOAD {
				segments = append(segments, segment{prog.Vaddr, prog.Filesz, prog})
			}
		}
	case "darwin":
		f, err := macho.NewFile(r)
		if err != nil {
			return executable{}, err
		}
		cpu := map[string]macho.Cpu{"amd64": macho.CpuAmd64, "arm64": macho.CpuArm64}[goarch]
		if f.Cpu != cpu || f.Magic != macho.Magic64 || f.ByteOrder != binary.LittleEndian || f.Type != macho.TypeExec || f.Symtab == nil {
			return executable{}, fmt.Errorf("expected Darwin %s executable with symbols", goarch)
		}
		for _, sym := range f.Symtab.Syms {
			symbols[sym.Name] = sym.Value
		}
		for _, load := range f.Loads {
			if seg, ok := load.(*macho.Segment); ok {
				segments = append(segments, segment{seg.Addr, seg.Filesz, seg})
			}
		}
	case "windows":
		f, err := pe.NewFile(r)
		if err != nil {
			return executable{}, err
		}
		opt, ok := f.OptionalHeader.(*pe.OptionalHeader64)
		machine := map[string]uint16{"amd64": pe.IMAGE_FILE_MACHINE_AMD64, "arm64": pe.IMAGE_FILE_MACHINE_ARM64}[goarch]
		if f.Machine != machine || !ok || f.Characteristics&pe.IMAGE_FILE_EXECUTABLE_IMAGE == 0 || f.Characteristics&pe.IMAGE_FILE_DLL != 0 {
			return executable{}, fmt.Errorf("expected Windows %s executable", goarch)
		}
		for _, sym := range f.Symbols {
			i := int(sym.SectionNumber) - 1
			if i >= 0 && i < len(f.Sections) {
				symbols[sym.Name] = opt.ImageBase + uint64(f.Sections[i].VirtualAddress) + uint64(sym.Value)
			}
		}
		for _, sec := range f.Sections {
			segments = append(segments, segment{opt.ImageBase + uint64(sec.VirtualAddress), uint64(sec.Size), sec})
		}
	default:
		return executable{}, fmt.Errorf("unsupported platform %s", goos)
	}
	return executable{
		address: func(name string) (uint64, bool) {
			addr, ok := symbols[name]
			if !ok && goos == "darwin" {
				addr, ok = symbols["_"+name]
			}
			return addr, ok
		},
		read: func(addr uint64, dst []byte) error {
			for _, s := range segments {
				if addr >= s.addr && uint64(len(dst)) <= s.size && addr-s.addr <= s.size-uint64(len(dst)) {
					_, err := s.reader.ReadAt(dst, int64(addr-s.addr))
					return err
				}
			}
			return fmt.Errorf("build identity points outside the executable data")
		},
	}, nil
}
