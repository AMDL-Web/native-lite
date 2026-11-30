package main

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"reflect"
	"unsafe"

	"github.com/AMDL-Web/amcore-go/fairplay"
)

type hit struct {
	x         [31]uint64
	fp, lr    uint64
	sp, pc    uint64
	ctxBase   uint64
	ctxBytes  uint64
	stackByte uint64
	ctx       []byte
	stack     []byte
}

func readCapture(path string) ([]hit, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(b) < 16 || string(b[:8]) != "A64CAP02" {
		return nil, fmt.Errorf("unsupported capture format")
	}
	count := int(binary.LittleEndian.Uint64(b[8:16]))
	pos := 16
	out := make([]hit, 0, count)
	for i := 0; i < count; i++ {
		var h hit
		if pos+248+56 > len(b) {
			return nil, fmt.Errorf("truncated capture hit %d", i)
		}
		for j := range h.x {
			h.x[j] = binary.LittleEndian.Uint64(b[pos+8*j:])
		}
		pos += 248
		vals := make([]uint64, 7)
		for j := range vals {
			vals[j] = binary.LittleEndian.Uint64(b[pos+8*j:])
		}
		pos += 56
		h.fp, h.lr, h.sp, h.pc, h.ctxBase, h.ctxBytes, h.stackByte = vals[0], vals[1], vals[2], vals[3], vals[4], vals[5], vals[6]
		if pos+int(h.ctxBytes)+int(h.stackByte) > len(b) {
			return nil, fmt.Errorf("truncated capture memory hit %d", i)
		}
		h.ctx = append([]byte(nil), b[pos:pos+int(h.ctxBytes)]...)
		pos += int(h.ctxBytes)
		h.stack = append([]byte(nil), b[pos:pos+int(h.stackByte)]...)
		pos += int(h.stackByte)
		out = append(out, h)
	}
	return out, nil
}

func templateJSON(ctx, state []byte, rax, rcx uint64) ([]byte, error) {
	zero := "0x0"
	return json.Marshal(map[string]any{
		"ctx":   base64.StdEncoding.EncodeToString(ctx),
		"state": base64.StdEncoding.EncodeToString(state),
		"rax":   fmt.Sprintf("0x%x", rax),
		"rcx":   fmt.Sprintf("0x%x", rcx),
		"rdx":   zero,
		"r9":    zero,
		"rbp":   zero,
	})
}

func tryTemplate(ctx, state []byte, rax, rcx uint64, ct, want []byte) bool {
	raw, err := templateJSON(ctx, state, rax, rcx)
	if err != nil {
		return false
	}
	t, err := fairplay.ParseTemplate(raw)
	if err != nil {
		return false
	}
	return tryParsedTemplate(t, ct, want)
}

func tryParsedTemplate(t *fairplay.Template, ct, want []byte) bool {
	n := min(len(ct), len(want), 16) &^ 15
	if n == 0 {
		return false
	}
	buf := append([]byte(nil), ct[:n]...)
	t.DecryptSample(buf)
	for i := range buf {
		if buf[i] != want[i] {
			return false
		}
	}
	return true
}

func setTemplateRax(t *fairplay.Template, rax uint32) {
	r1 := reflect.ValueOf(t).Elem().FieldByName("r1")
	raxField := r1.FieldByName("rax")
	*(*uint32)(unsafe.Pointer(raxField.UnsafeAddr())) = rax
}

func main() {
	capturePath := flag.String("capture", "", "A64CAP02 capture")
	ciphertextPath := flag.String("ciphertext", "", "encrypted sample bytes")
	plaintextPath := flag.String("plaintext", "", "native plaintext from the same decrypt context")
	outPath := flag.String("out", "", "write first matching x86-layout template JSON here")
	maxEnd := flag.Int("max-end", 0x2a00, "maximum arm64 stack end offset to scan")
	flag.Parse()
	if *capturePath == "" || *ciphertextPath == "" || *plaintextPath == "" {
		fmt.Fprintln(os.Stderr, "capture, ciphertext and plaintext are required")
		os.Exit(2)
	}
	hits, err := readCapture(*capturePath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "capture:", err)
		os.Exit(1)
	}
	ct, err := os.ReadFile(*ciphertextPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ciphertext:", err)
		os.Exit(1)
	}
	pt, err := os.ReadFile(*plaintextPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "plaintext:", err)
		os.Exit(1)
	}
	aligned := min(len(ct), len(pt)) &^ 15
	ct, pt = ct[:aligned], pt[:aligned]

	type result struct {
		Mode   string `json:"mode"`
		Hit    int    `json:"hit"`
		End    int    `json:"end"`
		Tested int    `json:"tested"`
		Bytes  int    `json:"bytes"`
	}
	tested := 0
	scanState := func(mode string, hi int, h hit, state []byte, end int) bool {
		// x9 is the index operand of the hooked second table-byte load and is
		// therefore rcx. x86 captures show that rax is also byte-sized, but it
		// does not survive in a fixed architectural arm64 register at the hook;
		// exhaust all 256 byte values for each plausible stack mapping. Parsing
		// once per stack layout keeps this scan practical.
		rcx := h.x[9]
		raw, err := templateJSON(h.ctx, state, 0, rcx)
		if err != nil {
			return false
		}
		t, err := fairplay.ParseTemplate(raw)
		if err != nil {
			return false
		}
		for rax := uint32(0); rax < 256; rax++ {
			setTemplateRax(t, rax)
			tested++
			if tryParsedTemplate(t, ct, pt) {
				fmt.Println(jsonString(map[string]any{"mode": mode, "hit": hi, "end": end, "tested": tested, "bytes": aligned}))
				writeOut(*outPath, h.ctx, state, uint64(rax), rcx)
				return true
			}
		}
		return false
	}
	for hi, h := range hits {
		if hi > 0 {
			break
		}
		if len(h.ctx) < 0x8000 || len(h.stack) < 0x2000 {
			continue
		}
		// Hypothesis A: the first 0x2000 bytes of the arm64 stack already use
		// the x86 negative-frame layout.
		state := make([]byte, 0x2100)
		copy(state, h.stack[:0x2000])
		if scanState("direct-byte-rax", hi, h, state, 0x2000) {
			return
		}
		// Sparse hypothesis: align the first table-index loads after the hook in
		// the x86 and arm64 instruction streams. These are the logical state slots
		// that feed ctx+0x2ee0 lookups. Unmapped slots remain zero; this is an
		// experiment, not a serialisation format.
		sparse := [][2]int{
			{0x500, 0x23d0}, {0x528, 0x2018}, {0x308, 0x23e0}, {0x688, 0x1fe8},
			{0x520, 0x2020}, {0x448, 0x2378}, {0x2f8, 0x1ff0}, {0x6b0, 0x2000},
			{0x468, 0x23c0}, {0x508, 0x1ff8}, {0x378, 0x1fd0}, {0x6c8, 0x2338},
			{0x518, 0x23e8}, {0x690, 0x1fb0}, {0x300, 0x2050}, {0x670, 0x2400},
			{0x488, 0x2048}, {0x480, 0x23f8}, {0x2c0, 0x23b0}, {0x698, 0x1f88},
			{0x460, 0x1f78},
		}
		state = make([]byte, 0x2100)
		sparseOK := true
		for _, m := range sparse {
			xoff, aoff := m[0], m[1]
			pos := 0x2000 - xoff
			if pos < 0 || pos+4 > len(state) || aoff+4 > len(h.stack) {
				sparseOK = false
				break
			}
			copy(state[pos:pos+4], h.stack[aoff:aoff+4])
		}
		if sparseOK && scanState("sparse-table-index-byte-rax", hi, h, state, 0) {
			return
		}
		// Hypothesis B: x86 rbp-negative slot N is arm64 sp+(end-N), so the
		// serialized x86 state is a contiguous slice ending at end.
		for end := 0x2000; end <= min(*maxEnd, len(h.stack)); end += 4 {
			state := make([]byte, 0x2100)
			copy(state, h.stack[end-0x2000:end])
			if scanState("slice-end-byte-rax", hi, h, state, end) {
				return
			}
		}
	}
	fmt.Println(jsonString(map[string]any{"matched": false, "hits": len(hits), "tested": tested, "bytes": aligned}))
	os.Exit(1)
}

func writeOut(path string, ctx, state []byte, rax, rcx uint64) {
	if path == "" {
		return
	}
	raw, err := templateJSON(ctx, state, rax, rcx)
	if err == nil {
		_ = os.WriteFile(path, raw, 0o600)
	}
}

func jsonString(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
