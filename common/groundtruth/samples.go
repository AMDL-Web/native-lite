package groundtruth

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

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

// DecryptSample posts one encrypted sample to /decrypt-sample and returns the
// aligned prefix plaintext the backend produced.
func DecryptSample(client *http.Client, base, adam, keyURI string, sample []byte) ([]byte, error) {
	aligned := len(sample) &^ 15
	if aligned == 0 {
		return nil, errors.New("sample shorter than one cipher block")
	}
	payload := map[string]string{
		"adamId": adam,
		"uri":    keyURI,
		"sample": base64.StdEncoding.EncodeToString(sample[:aligned]),
	}
	raw, status, err := PostJSON(client, base+"/decrypt-sample", payload)
	if err != nil {
		return nil, err
	}
	if status/100 != 2 {
		return nil, fmt.Errorf("decrypt-sample status %d", status)
	}
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, err
	}
	if env.Code != 0 {
		return nil, fmt.Errorf("decrypt-sample code %d %s", env.Code, env.Msg)
	}
	var data struct {
		Sample         string `json:"sample"`
		DecryptedBytes int    `json:"decryptedBytes"`
	}
	if err := json.Unmarshal(env.Data, &data); err != nil {
		return nil, err
	}
	out, err := base64.StdEncoding.DecodeString(data.Sample)
	if err != nil {
		return nil, err
	}
	if data.DecryptedBytes != aligned || len(out) != aligned {
		return nil, fmt.Errorf("aligned length %d/%d want %d", data.DecryptedBytes, len(out), aligned)
	}
	return out, nil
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
