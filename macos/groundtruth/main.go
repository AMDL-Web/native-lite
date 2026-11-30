package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/AMDL-Web/amcore-go/fairplay"
	amp4 "github.com/AMDL-Web/amcore-go/mp4"
	mp4ff "github.com/Eyevinn/mp4ff/mp4"
)

type envelope struct {
	Code int `json:"code"`
	Data struct {
		M3U8 string `json:"m3u8"`
	} `json:"data"`
}

type variant struct {
	attrs map[string]string
	uri   string
}

type segment struct {
	uri       string
	keyURI    string
	byteRange string
	index     int
}

type sampleMeta struct {
	Index          int    `json:"index"`
	Size           int    `json:"size"`
	Aligned        int    `json:"aligned"`
	CipherSHA256   string `json:"cipherSha256"`
	PlainSHA256    string `json:"plainSha256"`
	Plausible      bool   `json:"plausible"`
	File           string `json:"file"`
	IVBytes        int    `json:"ivBytes"`
	Subsamples     int    `json:"subsamples"`
	ClearBytes     int    `json:"clearBytes"`
	ProtectedBytes int    `json:"protectedBytes"`
}

type outputMeta struct {
	AdamID                 string       `json:"adamId"`
	Codec                  string       `json:"codec"`
	Scheme                 string       `json:"scheme"`
	KeyURI                 string       `json:"keyUri"`
	SegmentIndex           int          `json:"segmentIndex"`
	SegmentByteRange       string       `json:"segmentByteRange"`
	InitSHA256             string       `json:"initSha256"`
	EncryptedSegmentSHA256 string       `json:"encryptedSegmentSha256"`
	DefaultPerSampleIVSize byte         `json:"defaultPerSampleIvSize"`
	DefaultCryptByteBlock  byte         `json:"defaultCryptByteBlock"`
	DefaultSkipByteBlock   byte         `json:"defaultSkipByteBlock"`
	DefaultConstantIVLen   int          `json:"defaultConstantIvLen"`
	SampleCount            int          `json:"sampleCount"`
	Samples                []sampleMeta `json:"samples"`
}

func attrs(s string) map[string]string {
	out := map[string]string{}
	for _, p := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(p, "=")
		if !ok {
			continue
		}
		out[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), "\"")
	}
	return out
}

func fetch(client *http.Client, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "native-lite-research/1")
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode/100 != 2 {
		return nil, fmt.Errorf("GET playlist/status %s", res.Status)
	}
	return io.ReadAll(io.LimitReader(res.Body, 8<<20))
}

func fetchRange(client *http.Client, u, spec string) ([]byte, error) {
	parts := strings.Split(spec, "@")
	if len(parts) != 2 {
		return nil, fmt.Errorf("bad byterange %q", spec)
	}
	length, err1 := strconv.ParseInt(parts[0], 10, 64)
	start, err2 := strconv.ParseInt(parts[1], 10, 64)
	if err1 != nil || err2 != nil || length <= 0 || start < 0 {
		return nil, fmt.Errorf("bad byterange %q", spec)
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "native-lite-research/1")
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", start, start+length-1))
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusPartialContent && res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET range status %s", res.Status)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, length+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) != length {
		return nil, fmt.Errorf("range %q returned %d bytes", spec, len(b))
	}
	return b, nil
}

func parseMaster(master []byte, base string) []variant {
	lines := strings.Split(string(master), "\n")
	var out []variant
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "#EXT-X-STREAM-INF:") || i+1 >= len(lines) {
			continue
		}
		next := strings.TrimSpace(lines[i+1])
		if next == "" || strings.HasPrefix(next, "#") {
			continue
		}
		u, err := url.Parse(next)
		if err != nil {
			continue
		}
		b, _ := url.Parse(base)
		out = append(out, variant{attrs: attrs(strings.TrimPrefix(line, "#EXT-X-STREAM-INF:")), uri: b.ResolveReference(u).String()})
	}
	return out
}

func parseMedia(media []byte, base string) (initURI, initRange string, segs []segment, err error) {
	lines := strings.Split(string(media), "\n")
	key := ""
	pendingInf := false
	pendingRange := ""
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		switch {
		case strings.HasPrefix(line, "#EXT-X-KEY:"):
			key = attrs(strings.TrimPrefix(line, "#EXT-X-KEY:"))["URI"]
		case strings.HasPrefix(line, "#EXT-X-MAP:"):
			a := attrs(strings.TrimPrefix(line, "#EXT-X-MAP:"))
			initURI, initRange = a["URI"], a["BYTERANGE"]
		case strings.HasPrefix(line, "#EXTINF:"):
			pendingInf = true
		case strings.HasPrefix(line, "#EXT-X-BYTERANGE:"):
			pendingRange = strings.TrimPrefix(line, "#EXT-X-BYTERANGE:")
		case strings.HasPrefix(line, "#"):
		default:
			if pendingInf && pendingRange != "" {
				u, e := url.Parse(line)
				if e != nil {
					return "", "", nil, e
				}
				b, _ := url.Parse(base)
				segs = append(segs, segment{uri: b.ResolveReference(u).String(), keyURI: key, byteRange: pendingRange, index: len(segs)})
				pendingInf, pendingRange = false, ""
			}
		}
	}
	if initURI == "" || initRange == "" || len(segs) == 0 {
		return "", "", nil, errors.New("media playlist lacks map or byte-range segments")
	}
	u, e := url.Parse(initURI)
	if e != nil {
		return "", "", nil, e
	}
	b, _ := url.Parse(base)
	initURI = b.ResolveReference(u).String()
	return initURI, initRange, segs, nil
}

func trackTrex(moov *mp4ff.MoovBox, trackID uint32) *mp4ff.TrexBox {
	if moov == nil || moov.Mvex == nil || len(moov.Mvex.Trexs) == 0 {
		return nil
	}
	for _, x := range moov.Mvex.Trexs {
		if x.TrackID == trackID {
			return x
		}
	}
	return moov.Mvex.Trexs[0]
}

func hash(b []byte) string { sum := sha256.Sum256(b); return hex.EncodeToString(sum[:]) }

func plausible(codec string, sample []byte) bool {
	if codec == "alac" {
		return amp4.PlausibleALAC(sample)
	}
	return amp4.PlausibleAAC(sample)
}

func main() {
	manager := flag.String("manager", "http://127.0.0.1:61903", "wrapper-manager base URL")
	adam := flag.String("adam", "1720704575", "adam ID")
	codecWant := flag.String("codec", "alac", "codec substring to select")
	segmentIndex := flag.Int("segment", 1, "media segment index")
	keyWant := flag.String("key", "", "required key URI")
	templatePath := flag.String("template", "", "wrapper /key data JSON")
	outDir := flag.String("out", "", "private output directory")
	flag.Parse()
	if *templatePath == "" || *outDir == "" {
		fmt.Fprintln(os.Stderr, "template and out are required")
		os.Exit(2)
	}
	client := &http.Client{Timeout: 45 * time.Second}
	var env envelope
	q := url.Values{"adamId": {*adam}}
	body, err := fetch(client, *manager+"/m3u8?"+q.Encode())
	if err != nil {
		fatal(err)
	}
	if err := json.Unmarshal(body, &env); err != nil || env.Data.M3U8 == "" {
		fatal(fmt.Errorf("bad manager m3u8 response: %w", err))
	}
	master, err := fetch(client, env.Data.M3U8)
	if err != nil {
		fatal(err)
	}
	var selected *variant
	for _, v := range parseMaster(master, env.Data.M3U8) {
		if strings.Contains(v.attrs["CODECS"], *codecWant) {
			vv := v
			selected = &vv
			break
		}
	}
	if selected == nil {
		fatal(fmt.Errorf("no variant codec contains %q", *codecWant))
	}
	media, err := fetch(client, selected.uri)
	if err != nil {
		fatal(err)
	}
	initURI, initRange, segs, err := parseMedia(media, selected.uri)
	if err != nil {
		fatal(err)
	}
	if *segmentIndex < 0 || *segmentIndex >= len(segs) {
		fatal(fmt.Errorf("segment index %d outside 0..%d", *segmentIndex, len(segs)-1))
	}
	seg := segs[*segmentIndex]
	if *keyWant != "" && seg.keyURI != *keyWant {
		fatal(fmt.Errorf("segment key URI mismatch: got %s", seg.keyURI))
	}
	initBytes, err := fetchRange(client, initURI, initRange)
	if err != nil {
		fatal(err)
	}
	segBytes, err := fetchRange(client, seg.uri, seg.byteRange)
	if err != nil {
		fatal(err)
	}
	tmplRaw, err := os.ReadFile(*templatePath)
	if err != nil {
		fatal(err)
	}
	tmpl, err := fairplay.ParseTemplate(tmplRaw)
	if err != nil {
		fatal(err)
	}

	combined := append(bytes.Clone(initBytes), segBytes...)
	init, offset, err := amp4.ReadInitSegment(bytes.NewReader(combined), 0)
	if err != nil {
		fatal(err)
	}
	enc := amp4.InspectInitEncryption(init)
	trex := trackTrex(init.Moov, enc.TrackID)
	if trex == nil {
		fatal(errors.New("no trex for media track"))
	}
	r := bytes.NewReader(combined[offset:])
	frag, _, err := amp4.ReadNextFragment(r, offset)
	if err != nil {
		fatal(err)
	}
	if frag == nil {
		fatal(errors.New("no fragment in selected segment"))
	}
	for _, traf := range frag.Moof.Trafs {
		if ok, parsed := traf.ContainsSencBox(); ok && !parsed {
			if err := traf.ParseReadSenc(enc.DefaultPerSampleIVSize, frag.Moof.StartPos); err != nil {
				fatal(fmt.Errorf("parse senc: %w", err))
			}
		}
	}
	full, err := frag.GetFullSamples(trex)
	if err != nil {
		fatal(err)
	}
	if len(full) == 0 {
		fatal(errors.New("fragment has zero samples"))
	}
	if err := os.MkdirAll(*outDir, 0o700); err != nil {
		fatal(err)
	}
	meta := outputMeta{AdamID: *adam, Codec: enc.Codec, Scheme: enc.Scheme, KeyURI: seg.keyURI, SegmentIndex: seg.index, SegmentByteRange: seg.byteRange, InitSHA256: hash(initBytes), EncryptedSegmentSHA256: hash(segBytes), DefaultPerSampleIVSize: enc.DefaultPerSampleIVSize, DefaultCryptByteBlock: enc.DefaultCryptByteBlock, DefaultSkipByteBlock: enc.DefaultSkipByteBlock, DefaultConstantIVLen: len(enc.DefaultConstantIV), SampleCount: len(full)}
	var encs []amp4.SampleEncryption
	if len(frag.Moof.Trafs) > 0 && frag.Moof.Trafs[0].Senc != nil {
		senc := frag.Moof.Trafs[0].Senc
		for i, iv := range senc.IVs {
			e := amp4.SampleEncryption{IV: iv}
			if len(senc.SubSamples) > i {
				e.SubSamples = senc.SubSamples[i]
			}
			encs = append(encs, e)
		}
	}
	for i, s := range full {
		ct := bytes.Clone(s.Data)
		pt := bytes.Clone(s.Data)
		tmpl.DecryptSample(pt)
		name := fmt.Sprintf("sample_%04d", i)
		pair := append(ct, pt...)
		if err := os.WriteFile(filepath.Join(*outDir, name+".pair"), pair, 0o600); err != nil {
			fatal(err)
		}
		m := sampleMeta{Index: i, Size: len(ct), Aligned: len(ct) / 16 * 16, CipherSHA256: hash(ct), PlainSHA256: hash(pt), Plausible: plausible(enc.Codec, pt), File: name + ".pair"}
		if len(encs) > i {
			m.IVBytes = len(encs[i].IV)
			m.Subsamples = len(encs[i].SubSamples)
			for _, sub := range encs[i].SubSamples {
				m.ClearBytes += int(sub.BytesOfClearData)
				m.ProtectedBytes += int(sub.BytesOfProtectedData)
			}
		}
		meta.Samples = append(meta.Samples, m)
	}
	raw, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		fatal(err)
	}
	if err := os.WriteFile(filepath.Join(*outDir, "samples.json"), raw, 0o600); err != nil {
		fatal(err)
	}
	fmt.Printf("codec=%s scheme=%s key=%s segment=%d samples=%d plausible=%d/%d ivSize=%d cryptSkip=%d/%d\n", meta.Codec, meta.Scheme, meta.KeyURI, meta.SegmentIndex, meta.SampleCount, countPlausible(meta.Samples), len(meta.Samples), meta.DefaultPerSampleIVSize, meta.DefaultCryptByteBlock, meta.DefaultSkipByteBlock)
}

func countPlausible(samples []sampleMeta) int {
	n := 0
	for _, s := range samples {
		if s.Plausible {
			n++
		}
	}
	return n
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "groundtruth:", err)
	os.Exit(1)
}
