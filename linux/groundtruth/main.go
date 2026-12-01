// Command groundtruth verifies the Linux native-lite HTTP backend against an
// independent implementation.
//
// It drives a running native-lite server over loopback and checks:
//   - /status (including capabilities.key and keyEpoch), /token (including
//     refreshed_at and next_refresh_at), /m3u8, /lyrics, /webplayback shape
//     and liveness;
//   - /key + offline amcore-go/fairplay decryption for the prefetch and track
//     lanes: unaligned tail preservation, non-identity, codec plausibility,
//     byte-for-byte repeatability across two /key captures, and optional
//     -oracle byte-exact comparison;
//   - /license end-to-end with a Widevine L3 challenge from
//     github.com/AMDL-Web/amcore-go/widevine.
//
// Everything printed is a length, hash, boolean or public catalog ID.  Session
// tokens, key material, licenses and signed media URLs are never printed and
// are only written to a private (-work) directory for the runtime of the check.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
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
	"github.com/AMDL-Web/amcore-go/hls"
	amp4 "github.com/AMDL-Web/amcore-go/mp4"
	"github.com/AMDL-Web/amcore-go/widevine"
	mp4ff "github.com/Eyevinn/mp4ff/mp4"
)

type envelope struct {
	Code int             `json:"code"`
	Msg  string          `json:"msg"`
	Data json.RawMessage `json:"data"`
}

type variant struct {
	attrs map[string]string
	uri   string
}

type mediaSegment struct {
	uri       string
	keyURI    string
	byteRange string
	index     int
}

func main() {
	base := flag.String("base", "http://127.0.0.1:12345", "native-lite server base URL")
	adam := flag.String("adam", "1720704575", "adam ID")
	work := flag.String("work", "", "private working directory for key templates and media")
	samples := flag.Int("samples", 6, "samples to verify per key lane")
	segment := flag.Int("segment", 1, "media segment index for the track key lane")
	oracle := flag.String("oracle", "", "optional private directory with <song>-<lane>.pt oracle plaintexts")
	doLicense := flag.Bool("license", true, "verify /license with a Widevine L3 challenge")
	doWeb := flag.Bool("web", true, "verify /lyrics and /webplayback")
	dumpCT := flag.String("dumpct", "", "write the first encrypted sample of each lane here (ciphertext only, for research harnesses)")
	soakSeconds := flag.Int("soak", 0, "run the M6 soak for this many seconds instead of the one-pass check")
	soakSongs := flag.String("soaksongs", "", "comma-separated adam IDs for the soak (default: -adam)")
	soakSleepMS := flag.Int("soaksleep", 1500, "milliseconds between soak rounds")
	soakBatch := flag.Int("soakbatch", 3, "samples decrypted per soak round")
	flag.Parse()
	if *work == "" {
		fatal(errors.New("-work is required (private directory)"))
	}
	if err := os.MkdirAll(*work, 0o700); err != nil {
		fatal(err)
	}
	client := &http.Client{Timeout: 45 * time.Second}
	if *soakSeconds > 0 {
		songs := []string{*adam}
		if *soakSongs != "" {
			songs = strings.Split(*soakSongs, ",")
		}
		if err := runSoak(*base, *work, songs, *soakSeconds, *soakSleepMS, *soakBatch); err != nil {
			fmt.Printf("{\"result\":\"fail\",\"error\":%q}\n", err.Error())
			os.Exit(1)
		}
		return
	}
	ok := true

	status := checkStatus(client, *base)
	fmt.Printf("{\"check\":\"status\",\"code\":%d,\"regions\":%v,\"nameLen\":%d,\"keyCap\":%t,\"keyEpoch\":%d}\n",
		status.code, status.regions, status.nameLen, status.keyCap, status.keyEpoch)
	ok = ok && status.code == 0 && len(status.regions) > 0 && status.keyCap

	tok := checkToken(client, *base)
	fmt.Printf("{\"check\":\"token\",\"musicTokenLen\":%d,\"region\":%q,\"refreshedAt\":%d,\"nextRefreshAt\":%d}\n",
		tok.musicTokenLen, tok.region, tok.refreshedAt, tok.nextRefreshAt)
	ok = ok && tok.musicTokenLen > 0 && tok.nextRefreshAt > 0

	if *doWeb {
		lyricsLen := checkLyrics(client, *base, *adam)
		fmt.Printf("{\"check\":\"lyrics\",\"bytes\":%d}\n", lyricsLen)
		ok = ok && lyricsLen > 0
	}

	master := getM3U8(client, *base, *adam)
	fmt.Printf("{\"check\":\"m3u8\",\"urlLen\":%d,\"https\":%t}\n", len(master), strings.HasPrefix(master, "https://"))
	ok = ok && strings.HasPrefix(master, "https://")

	deviceLanes := deviceKeyLanes(client, master, *adam, *segment)
	for _, lane := range deviceLanes {
		// Each lane carries its own key URI and its own segment: the prefetch
		// lane is segment 0, the track lane is the requested segment.
		if lane.name == "track" && lane.segment.index != *segment {
			continue
		}
		res := verifyLane(client, *base, *adam, *work, *oracle, lane, *samples, *dumpCT)
		fmt.Println(res)
		ok = ok && res.ok()
	}

	if *doWeb {
		if webLen, err := checkWebPlayback(client, *base, *adam, *work); err != nil {
			fmt.Printf("{\"check\":\"webplayback\",\"error\":%q}\n", err.Error())
			ok = false
		} else {
			ok = ok && webLen > 0
		}
		if *doLicense {
			res, err := checkLicense(client, *base, *adam, *work)
			if err != nil {
				fmt.Printf("{\"check\":\"license\",\"error\":%q}\n", err.Error())
				ok = false
			} else {
				fmt.Println(res)
				ok = ok && res.ok()
			}
		}
	}

	if ok {
		fmt.Println("{\"result\":\"pass\"}")
		return
	}
	fmt.Println("{\"result\":\"fail\"}")
	os.Exit(1)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "groundtruth:", err)
	os.Exit(2)
}

func envelopeGet(client *http.Client, u string) (envelope, error) {
	res, err := client.Get(u)
	if err != nil {
		return envelope{}, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	if err != nil {
		return envelope{}, err
	}
	if res.StatusCode/100 != 2 {
		return envelope{}, fmt.Errorf("GET %s status %d", redact(u), res.StatusCode)
	}
	var env envelope
	if err := json.Unmarshal(body, &env); err != nil {
		return envelope{}, err
	}
	return env, nil
}

// redact drops the query and any signed path from error text.
func redact(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return "<url>"
	}
	host := p.Host
	if !strings.Contains(host, "127.0.0.1") && !strings.Contains(host, "localhost") {
		host = "remote"
	}
	return p.Scheme + "://" + host + p.Path
}

type statusInfo struct {
	code     int
	regions  []string
	nameLen  int
	keyCap   bool
	keyEpoch int64
}

func checkStatus(client *http.Client, base string) statusInfo {
	env, err := envelopeGet(client, base+"/status")
	if err != nil {
		fmt.Printf("{\"check\":\"status\",\"error\":%q}\n", err.Error())
		return statusInfo{code: -1}
	}
	var data struct {
		Regions      []string `json:"regions"`
		Name         string   `json:"name"`
		KeyEpoch     int64    `json:"keyEpoch"`
		Capabilities *struct {
			Key bool `json:"key"`
		} `json:"capabilities"`
	}
	_ = json.Unmarshal(env.Data, &data)
	return statusInfo{
		code:     env.Code,
		regions:  data.Regions,
		nameLen:  len(data.Name),
		keyCap:   data.Capabilities != nil && data.Capabilities.Key,
		keyEpoch: data.KeyEpoch,
	}
}

type tokenInfo struct {
	region        string
	musicTokenLen int
	refreshedAt   int64
	nextRefreshAt int64
}

func checkToken(client *http.Client, base string) tokenInfo {
	env, err := envelopeGet(client, base+"/token")
	if err != nil {
		return tokenInfo{}
	}
	var data struct {
		Region        string  `json:"region"`
		MusicToken    string  `json:"music_token"`
		RefreshedAt   float64 `json:"refreshed_at"`
		NextRefreshAt float64 `json:"next_refresh_at"`
	}
	_ = json.Unmarshal(env.Data, &data)
	return tokenInfo{
		region:        data.Region,
		musicTokenLen: len(data.MusicToken),
		refreshedAt:   int64(data.RefreshedAt),
		nextRefreshAt: int64(data.NextRefreshAt),
	}
}

func checkLyrics(client *http.Client, base, adam string) int {
	env, err := envelopeGet(client, base+"/lyrics?adamId="+adam+"&language=en-US&syllable=true")
	if err != nil {
		return 0
	}
	var data struct {
		Lyrics string `json:"lyrics"`
	}
	_ = json.Unmarshal(env.Data, &data)
	return len(data.Lyrics)
}

func getM3U8(client *http.Client, base, adam string) string {
	env, err := envelopeGet(client, base+"/m3u8?adamId="+adam)
	if err != nil {
		return ""
	}
	var data struct {
		M3U8 string `json:"m3u8"`
	}
	_ = json.Unmarshal(env.Data, &data)
	return data.M3U8
}

func fetch(client *http.Client, u string) ([]byte, error) {
	res, err := client.Get(u)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode/100 != 2 {
		return nil, fmt.Errorf("GET %s status %d", redact(u), res.StatusCode)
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
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", start, start+length-1))
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusPartialContent && res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET range %s status %d", redact(u), res.StatusCode)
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
		out = append(out, variant{
			attrs: hls.ParseAttrs(strings.TrimPrefix(line, "#EXT-X-STREAM-INF:")),
			uri:   b.ResolveReference(u).String(),
		})
	}
	return out
}

func parseMediaList(media []byte, base string) (initStr string, segs []mediaSegment, err error) {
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
			key = hls.ParseAttrs(strings.TrimPrefix(line, "#EXT-X-KEY:"))["URI"]
		case strings.HasPrefix(line, "#EXT-X-MAP:"):
			a := hls.ParseAttrs(strings.TrimPrefix(line, "#EXT-X-MAP:"))
			u, parseErr := url.Parse(a["URI"])
			if parseErr != nil {
				return "", nil, parseErr
			}
			b, _ := url.Parse(base)
			initStr = b.ResolveReference(u).String() + "|" + a["BYTERANGE"]
		case strings.HasPrefix(line, "#EXTINF:"):
			pendingInf = true
		case strings.HasPrefix(line, "#EXT-X-BYTERANGE:"):
			pendingRange = strings.TrimSpace(strings.TrimPrefix(line, "#EXT-X-BYTERANGE:"))
		case strings.HasPrefix(line, "#"):
		default:
			if pendingInf && pendingRange != "" {
				u, parseErr := url.Parse(line)
				if parseErr != nil {
					return "", nil, parseErr
				}
				b, _ := url.Parse(base)
				segs = append(segs, mediaSegment{
					uri:       b.ResolveReference(u).String(),
					keyURI:    key,
					byteRange: pendingRange,
					index:     len(segs),
				})
				pendingInf, pendingRange = false, ""
			}
		}
	}
	if initStr == "" || len(segs) == 0 {
		return "", nil, errors.New("media playlist lacks map or byte-range segments")
	}
	return initStr, segs, nil
}

type lane struct {
	name    string
	adam    string
	keyURI  string
	segment mediaSegment
	initURI string
	initRng string
	codec   string
}

func deviceKeyLanes(client *http.Client, master, trackAdam string, trackSegment int) []lane {
	body, err := fetch(client, master)
	if err != nil {
		return nil
	}
	var chosen *variant
	for _, v := range parseMaster(body, master) {
		if strings.Contains(v.attrs["CODECS"], "alac") {
			vv := v
			chosen = &vv
			break
		}
	}
	if chosen == nil {
		for _, v := range parseMaster(body, master) {
			if strings.Contains(v.attrs["CODECS"], "mp4a.40.2") {
				vv := v
				chosen = &vv
				break
			}
		}
	}
	if chosen == nil {
		return nil
	}
	media, err := fetch(client, chosen.uri)
	if err != nil {
		return nil
	}
	initSpec, segs, err := parseMediaList(media, chosen.uri)
	if err != nil {
		return nil
	}
	parts := strings.SplitN(initSpec, "|", 2)
	codec := "aac"
	if strings.Contains(chosen.attrs["CODECS"], "alac") {
		codec = "alac"
	}
	var lanes []lane
	indices := []int{0, trackSegment}
	if trackSegment == 0 {
		indices = []int{0}
	}
	for _, idx := range indices {
		if idx >= len(segs) {
			continue
		}
		adam := trackAdam
		name := "track"
		if idx == 0 {
			adam = "0"
			name = "prefetch"
		}
		if !strings.HasPrefix(segs[idx].keyURI, "skd://") {
			continue
		}
		lanes = append(lanes, lane{
			name: name, adam: adam, keyURI: segs[idx].keyURI, segment: segs[idx],
			initURI: parts[0], initRng: parts[1], codec: codec,
		})
	}
	return lanes
}

type laneResult struct {
	Check          string `json:"check"`
	Lane           string `json:"lane"`
	Codec          string `json:"codec"`
	Segment        int    `json:"segment"`
	KeyBytes       int    `json:"keyBytes"`
	TemplateBytes  int    `json:"templateBytes"`
	Samples        int    `json:"samples"`
	Verified       int    `json:"verified"`
	Mismatches     int    `json:"mismatches"`
	Plausible      int    `json:"plausibleTemari"`
	Oracle         bool   `json:"oracle,omitempty"`
	VerifiedOracle int    `json:"verifiedOracle,omitempty"`
	RepeatStable   *bool  `json:"repeatStable,omitempty"`
	UnchangedFirst bool   `json:"unchangedFirst"`
	Error          string `json:"error,omitempty"`
}

func (r laneResult) ok() bool {
	if r.Error != "" || r.Samples == 0 || r.Mismatches > 0 || r.Verified != r.Samples || r.UnchangedFirst {
		return false
	}
	if r.RepeatStable != nil && !*r.RepeatStable {
		return false
	}
	if r.Oracle && r.VerifiedOracle < 1 {
		return false
	}
	return true
}

func (r laneResult) String() string {
	b, _ := json.Marshal(r)
	return string(b)
}

func fetchKeyTemplate(client *http.Client, base, adam, keyURI, savePath string) (*fairplay.Template, int, int, error) {
	keyURL := base + "/key?" + url.Values{"adamId": {adam}, "uri": {keyURI}}.Encode()
	env, err := envelopeGet(client, keyURL)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("key request failed: %w", err)
	}
	if env.Code != 0 {
		return nil, 0, 0, fmt.Errorf("key code %d %s", env.Code, env.Msg)
	}
	if savePath != "" {
		if err := os.WriteFile(savePath, env.Data, 0o600); err != nil {
			return nil, 0, 0, errors.New("key write failed")
		}
	}
	var kd struct {
		ContentKey string `json:"contentKey"`
		Ctx        string `json:"ctx"`
		State      string `json:"state"`
	}
	if err := json.Unmarshal(env.Data, &kd); err != nil {
		return nil, 0, 0, errors.New("key json invalid")
	}
	tmpl, err := fairplay.ParseTemplate(env.Data)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("template parse failed: %w", err)
	}
	return tmpl, len(kd.ContentKey), len(kd.Ctx) + len(kd.State), nil
}

func verifyLane(client *http.Client, base, songAdam, work, oracleDir string, l lane, limit int, dumpCT string) laneResult {
	res := laneResult{Check: "key-decrypt", Lane: l.name, Codec: l.codec, Segment: l.segment.index}

	samples, err := extractSamples(client, l, limit)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	usable := samples[:0]
	for _, ct := range samples {
		if len(ct) >= 16 {
			usable = append(usable, ct)
		}
	}
	if len(usable) == 0 {
		res.Error = "no sample of at least one cipher block"
		return res
	}
	res.Samples = len(usable)

	if dumpCT != "" {
		if err := os.WriteFile(filepath.Join(dumpCT, l.name+"-sample0.ct"), usable[0], 0o600); err != nil {
			res.Error = "ciphertext dump failed"
			return res
		}
	}

	keyPath := filepath.Join(work, "key-"+l.name+".json")
	tmpl, keyBytes, tmplBytes, err := fetchKeyTemplate(client, base, l.adam, l.keyURI, keyPath)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.KeyBytes = keyBytes
	res.TemplateBytes = tmplBytes

	var oraclePlain []byte
	if oracleDir != "" {
		candidates := []string{
			filepath.Join(oracleDir, songAdam+"-"+l.codec+"-"+l.name+".pt"),
			filepath.Join(oracleDir, songAdam+"-"+l.name+".pt"),
		}
		for _, candidate := range candidates {
			if raw, readErr := os.ReadFile(candidate); readErr == nil {
				oraclePlain = raw
				res.Oracle = true
				break
			}
		}
	}

	for i, ct := range usable {
		plain := bytes.Clone(ct)
		tmpl.DecryptSample(plain)
		aligned := len(ct) &^ 15
		got := plain[:aligned]
		if len(plain) != aligned && !bytes.Equal(plain[aligned:], ct[aligned:]) {
			res.Error = "fairplay changed the unaligned tail"
			return res
		}
		if plausible(l.codec, plain) {
			res.Plausible++
		} else {
			res.Mismatches++
			fmt.Printf("{\"check\":\"implausible\",\"lane\":%q,\"sample\":%d,\"temariSha\":%q}\n",
				l.name, i, hash(got))
			continue
		}
		if i == 0 {
			if bytes.Equal(got, ct[:aligned]) {
				res.UnchangedFirst = true
			}
			// Re-fetch /key and verify a second independent template capture
			// decrypts sample 0 byte-for-byte identically.
			secondTmpl, _, _, err2 := fetchKeyTemplate(client, base, l.adam, l.keyURI, "")
			stable := false
			if err2 == nil {
				again := bytes.Clone(ct)
				secondTmpl.DecryptSample(again)
				stable = bytes.Equal(again[:aligned], got)
			}
			res.RepeatStable = &stable
			if oraclePlain != nil {
				if bytes.Equal(got, oraclePlain) {
					res.VerifiedOracle++
				} else {
					res.Mismatches++
					fmt.Printf("{\"check\":\"oracleMismatch\",\"lane\":%q,\"temariSha\":%q,\"oracleSha\":%q}\n",
						l.name, hash(got), hash(oraclePlain))
					continue
				}
			}
		}
		res.Verified++
	}
	return res
}

// extractSamples fetches the init + media segment and returns the encrypted
// sample payloads of the first fragment.
func extractSamples(client *http.Client, l lane, limit int) ([][]byte, error) {
	initBytes, err := fetchRange(client, l.initURI, l.initRng)
	if err != nil {
		return nil, fmt.Errorf("init fetch failed: %w", err)
	}
	segBytes, err := fetchRange(client, l.segment.uri, l.segment.byteRange)
	if err != nil {
		return nil, fmt.Errorf("segment fetch failed: %w", err)
	}
	combined := append(bytes.Clone(initBytes), segBytes...)
	init, offset, err := amp4.ReadInitSegment(bytes.NewReader(combined), 0)
	if err != nil {
		return nil, fmt.Errorf("init parse failed: %w", err)
	}
	enc := amp4.InspectInitEncryption(init)
	trex := trackTrex(init.Moov, enc.TrackID)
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
	for _, s := range full {
		out = append(out, bytes.Clone(s.Data))
	}
	return out, nil
}

func checkWebPlayback(client *http.Client, base, adam, work string) (int, error) {
	env, err := envelopeGet(client, base+"/webplayback?adamId="+adam)
	if err != nil {
		return 0, err
	}
	var data struct {
		M3U8 string `json:"m3u8"`
	}
	if err := json.Unmarshal(env.Data, &data); err != nil {
		return 0, err
	}
	if data.M3U8 == "" {
		return 0, errors.New("empty playlist")
	}
	if err := os.WriteFile(filepath.Join(work, "webplayback.url"), []byte(data.M3U8+"\n"), 0o600); err != nil {
		return 0, err
	}
	fmt.Printf("{\"check\":\"webplayback\",\"urlLen\":%d,\"https\":%t}\n", len(data.M3U8), strings.HasPrefix(data.M3U8, "https://"))
	return len(data.M3U8), nil
}

type licenseResult struct {
	Check        string `json:"check"`
	Pass         bool   `json:"ok"`
	LicenseBytes int    `json:"licenseBytes"`
	Renew        int    `json:"renew"`
	KeyCount     int    `json:"keyCount"`
	ContentKeys  int    `json:"contentKeys"`
	KidMatches   bool   `json:"kidMatches"`
	Error        string `json:"error,omitempty"`
}

func (r licenseResult) ok() bool { return r.Pass }

func (r licenseResult) String() string {
	b, _ := json.Marshal(r)
	return string(b)
}

func checkLicense(client *http.Client, base, adam, work string) (licenseResult, error) {
	res := licenseResult{Check: "license"}
	webURL, err := os.ReadFile(filepath.Join(work, "webplayback.url"))
	if err != nil {
		return res, errors.New("webplayback url missing")
	}
	master, err := fetch(client, strings.TrimSpace(string(webURL)))
	if err != nil {
		return res, err
	}
	// /webplayback returns either a master playlist (variants) or the AAC-LC
	// media playlist itself, depending on the track; accept both shapes.
	webBase := strings.TrimSpace(string(webURL))
	if bytes.Contains(master, []byte("#EXT-X-STREAM-INF")) {
		mediaURI := ""
		for _, v := range parseMaster(master, webBase) {
			if strings.Contains(v.attrs["CODECS"], "mp4a.40.2") {
				mediaURI = v.uri
				break
			}
		}
		if mediaURI == "" {
			return res, errors.New("no aac-lc variant in web playback")
		}
		webBase = mediaURI
		if master, err = fetch(client, mediaURI); err != nil {
			return res, err
		}
	}
	media := master
	wv, err := hls.ParseAACLCMedia(string(media), webBase)
	if err != nil {
		return res, err
	}
	kid, err := base64.StdEncoding.DecodeString(wv.KID)
	if err != nil {
		if kid, err = base64.RawURLEncoding.DecodeString(wv.KID); err != nil {
			return res, errors.New("playlist KID is not base64")
		}
	}
	session, err := widevine.NewSession(kid)
	if err != nil {
		return res, err
	}
	payload := map[string]string{
		"adamId":    adam,
		"challenge": base64.StdEncoding.EncodeToString(session.Challenge),
		"uri":       wv.KeyURI,
		"drm-type":  "wv",
	}
	body, _ := json.Marshal(payload)
	httpRes, err := client.Post(base+"/license", "application/json", bytes.NewReader(body))
	if err != nil {
		return res, err
	}
	defer httpRes.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(httpRes.Body, 8<<20))
	if err != nil {
		return res, err
	}
	if httpRes.StatusCode/100 != 2 {
		return res, fmt.Errorf("license endpoint status %d", httpRes.StatusCode)
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return res, err
	}
	if env.Code != 0 {
		return res, fmt.Errorf("license endpoint code %d", env.Code)
	}
	var data struct {
		License string `json:"license"`
		Renew   int    `json:"renew"`
	}
	if err := json.Unmarshal(env.Data, &data); err != nil {
		return res, err
	}
	license, err := base64.StdEncoding.DecodeString(data.License)
	if err != nil {
		return res, errors.New("license is not base64")
	}
	res.LicenseBytes = len(license)
	res.Renew = data.Renew
	keys, err := session.Keys(license)
	if err != nil {
		return res, fmt.Errorf("license verification failed: %w", err)
	}
	res.KeyCount = len(keys)
	shortKid := kid
	if len(shortKid) > 16 {
		shortKid = shortKid[len(shortKid)-16:]
	}
	for _, k := range keys {
		if k.Type != widevine.KeyTypeContent || len(k.Key) == 0 {
			continue
		}
		res.ContentKeys++
		if bytes.Equal(k.KID, shortKid) {
			res.KidMatches = true
		}
	}
	res.Pass = res.ContentKeys > 0 && res.KidMatches
	if !res.Pass {
		return res, errors.New("license carried no matching content key")
	}
	return res, nil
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

func hash(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

func plausible(codec string, sample []byte) bool {
	if codec == "alac" {
		return amp4.PlausibleALAC(sample)
	}
	return amp4.PlausibleAAC(sample)
}
