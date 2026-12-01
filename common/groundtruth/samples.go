package groundtruth

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/AMDL-Web/amcore-go/fairplay"
	amp4 "github.com/AMDL-Web/amcore-go/mp4"
	mp4ff "github.com/Eyevinn/mp4ff/mp4"
)

// ExtractSamples fetches the init + one media segment and returns the encrypted
// sample payloads of the first fragment.
func ExtractSamples(client *http.Client, lane Lane, limit int) ([][]byte, error) {
	initBytes, err := FetchRange(client, lane.InitURI, lane.InitRng)
	if err != nil {
		return nil, fmt.Errorf("init fetch failed: %w", err)
	}
	segBytes, err := FetchRange(client, lane.Segment.URI, lane.Segment.ByteRange)
	if err != nil {
		return nil, fmt.Errorf("segment fetch failed: %w", err)
	}
	combined := append(bytes.Clone(initBytes), segBytes...)
	init, offset, err := amp4.ReadInitSegment(bytes.NewReader(combined), 0)
	if err != nil {
		return nil, fmt.Errorf("init parse failed: %w", err)
	}
	enc := amp4.InspectInitEncryption(init)
	trex := TrackTrex(init.Moov, enc.TrackID)
	if trex == nil {
		return nil, errors.New("no trex for media track")
	}
	frag, _, err := amp4.ReadNextFragment(bytes.NewReader(combined[offset:]), offset)
	if err != nil || frag == nil {
		return nil, errors.New("fragment parse failed")
	}
	for _, traf := range frag.Moof.Trafs {
		if ok, parsed := traf.ContainsSencBox(); ok && !parsed {
			if err := traf.ParseReadSenc(enc.DefaultPerSampleIVSize, frag.Moof.StartPos); err != nil {
				return nil, errors.New("senc parse failed")
			}
		}
	}
	full, err := frag.GetFullSamples(trex)
	if err != nil || len(full) == 0 {
		return nil, errors.New("no samples in fragment")
	}
	if limit > 0 && limit < len(full) {
		full = full[:limit]
	}
	out := make([][]byte, 0, len(full))
	for _, sample := range full {
		out = append(out, bytes.Clone(sample.Data))
	}
	return out, nil
}

// KeyTemplateResult holds a parsed FairPlay template fetched from GET /key
// alongside non-secret size/arch metadata and optional NATIVE_KEY_VERIFY data.
type KeyTemplateResult struct {
	Template      *fairplay.Template
	Arch          string
	KeyBytes      int
	TemplateBytes int
	VerifySample  []byte
	VerifyPlain   []byte
}

// FetchKeyTemplate requests GET /key for (adam, keyURI), optionally persists
// the raw template JSON to workPath (mode 0600), and parses it using
// amcore-go/fairplay (supporting both x86_64 and arm64 templates).
func FetchKeyTemplate(client *http.Client, base, adam, keyURI, workPath string) (KeyTemplateResult, error) {
	keyURL := base + "/key?" + url.Values{"adamId": {adam}, "uri": {keyURI}}.Encode()
	env, err := EnvelopeGet(client, keyURL)
	if err != nil {
		return KeyTemplateResult{}, fmt.Errorf("key request failed: %w", err)
	}
	if env.Code != 0 {
		return KeyTemplateResult{}, fmt.Errorf("key code %d %s", env.Code, env.Msg)
	}
	if workPath != "" {
		if err := WritePrivate(workPath, env.Data); err != nil {
			return KeyTemplateResult{}, fmt.Errorf("key write failed: %w", err)
		}
	}
	var meta struct {
		Arch       string `json:"arch"`
		ContentKey string `json:"contentKey"`
		Ctx        string `json:"ctx"`
		State      string `json:"state"`
		Frame      string `json:"frame"`
		Verify     *struct {
			Sample string `json:"sample"`
			Plain  string `json:"plain"`
		} `json:"verify"`
	}
	if err := json.Unmarshal(env.Data, &meta); err != nil {
		return KeyTemplateResult{}, errors.New("key json invalid")
	}
	tmpl, err := fairplay.ParseTemplate(env.Data)
	if err != nil {
		return KeyTemplateResult{}, fmt.Errorf("template parse failed: %w", err)
	}
	arch := meta.Arch
	if arch == "" {
		arch = "x86_64"
	}
	tmplBytes := len(meta.Ctx) + len(meta.State) + len(meta.Frame)
	out := KeyTemplateResult{
		Template:      tmpl,
		Arch:          arch,
		KeyBytes:      len(meta.ContentKey),
		TemplateBytes: tmplBytes,
	}
	if meta.Verify != nil && meta.Verify.Sample != "" && meta.Verify.Plain != "" {
		s, err1 := base64.StdEncoding.DecodeString(meta.Verify.Sample)
		p, err2 := base64.StdEncoding.DecodeString(meta.Verify.Plain)
		if err1 != nil || err2 != nil {
			return KeyTemplateResult{}, errors.New("key verify payload invalid base64")
		}
		out.VerifySample = s
		out.VerifyPlain = p
	}
	return out, nil
}

// DecryptWithTemplate decrypts one encrypted sample locally using a parsed
// FairPlay template and checks that any unaligned tail (< 16 bytes) is left
// untouched. It returns the decrypted sample buffer and its 16-byte-aligned
// prefix length.
func DecryptWithTemplate(tmpl *fairplay.Template, sample []byte) ([]byte, int, error) {
	if tmpl == nil {
		return nil, 0, errors.New("nil fairplay template")
	}
	aligned := len(sample) &^ 15
	if aligned == 0 {
		return nil, 0, errors.New("sample shorter than one cipher block")
	}
	out := bytes.Clone(sample)
	tmpl.DecryptSample(out)
	if len(out) != aligned && !bytes.Equal(out[aligned:], sample[aligned:]) {
		return nil, 0, errors.New("fairplay modified the unaligned tail")
	}
	return out, aligned, nil
}

// Plausible checks whether a decrypted sample looks like the codec it claims
// to be.  A wrong key produces random bytes, which these predicates reject.
func Plausible(codec string, sample []byte) bool {
	if codec == "alac" {
		return amp4.PlausibleALAC(sample)
	}
	return amp4.PlausibleAAC(sample)
}

// TrackTrex returns the trex for a track ID (or the first one).
func TrackTrex(moov *mp4ff.MoovBox, trackID uint32) *mp4ff.TrexBox {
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
