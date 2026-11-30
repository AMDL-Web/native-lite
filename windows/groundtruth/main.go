// native-lite Windows groundtruth harness.
//
// Drives a running native-lite server over loopback and proves what
// docs/native-backend.md requires of the Windows backend:
//
//   - /status, /token, /lyrics, /m3u8, /webplayback answer, in the wrapper-lite
//     envelope;
//   - /key returns a template that decrypts real media: every ciphertext sample
//     is decrypted twice — once by the native runtime through /decrypt-sample,
//     once by pure-Go Temari using the template /key returned for the same lane
//     and media segment — and the aligned prefixes are compared byte-for-byte;
//   - /license completes a real Widevine L3 exchange whose KID matches the
//     /webplayback playlist;
//   - -soak runs the M6 soak, -rotationcheck proves the sample decrypt is
//     stable across a playback-lease rotation.
//
// The platform-neutral parts (envelope, HLS lanes, sample extraction, license)
// live in common/groundtruth and are shared with macos/groundtruth; what stays
// here is the Windows proof: byte-exactness against Temari, because this
// platform exposes /key.
//
// Everything printed is a length, hash, boolean or public catalog ID.  Session
// tokens, key material, licenses and signed media URLs are never printed and
// are only written to a private (-work) directory for the runtime of the check.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/AMDL-Web/amcore-go/fairplay"

	gt "native-lite/common/groundtruth"
)

func main() {
	base := flag.String("base", "http://127.0.0.1:12345", "native-lite server base URL")
	adam := flag.String("adam", "1720704575", "adam ID")
	work := flag.String("work", "", "private working directory for key templates and media")
	samples := flag.Int("samples", 6, "samples to verify per key lane")
	segment := flag.Int("segment", 1, "media segment index for the track key lane")
	doLicense := flag.Bool("license", true, "verify /license with a Widevine L3 challenge")
	doWeb := flag.Bool("web", true, "verify /lyrics and /webplayback")
	order := flag.String("order", "key-first", "key-first|native-first: which license acquisition happens first")
	dumpCT := flag.String("dumpct", "", "write the first encrypted sample of each lane here (ciphertext only, for the decrypt harness)")
	soakSeconds := flag.Int("soak", 0, "run the M6 soak for this many seconds instead of the one-pass check")
	soakSongs := flag.String("soaksongs", "", "comma-separated adam IDs for the soak (default: -adam)")
	soakSleepMS := flag.Int("soaksleep", 1500, "milliseconds between soak rounds")
	soakBatch := flag.Int("soakbatch", 3, "samples decrypted per soak round")
	rotationWait := flag.Int("rotationcheck", 0, "wait this many seconds between two native decrypts of the same ciphertext (lease-rotation correctness)")
	flag.Parse()
	if *work == "" {
		fatal(errors.New("-work is required (private directory)"))
	}
	if err := os.MkdirAll(*work, 0o700); err != nil {
		fatal(err)
	}
	client := &http.Client{Timeout: 45 * time.Second}

	if *rotationWait > 0 {
		if err := runRotationCheck(client, *base, *adam, *samples, *rotationWait); err != nil {
			fmt.Printf("{\"result\":\"fail\",\"error\":%q}\n", err.Error())
			os.Exit(1)
		}
		return
	}
	if *soakSeconds > 0 {
		songs := []string{*adam}
		if *soakSongs != "" {
			songs = strings.Split(*soakSongs, ",")
		}
		if err := runSoak(client, *base, *work, songs, *soakSeconds, *soakSleepMS, *soakBatch); err != nil {
			fmt.Printf("{\"result\":\"fail\",\"error\":%q}\n", err.Error())
			os.Exit(1)
		}
		return
	}

	ok := true

	status := checkStatus(client, *base)
	fmt.Printf("{\"check\":\"status\",\"code\":%d,\"regions\":%v,\"nameLen\":%d}\n",
		status.code, status.regions, status.nameLen)
	ok = ok && status.code == 0 && len(status.regions) > 0

	tokenLen, tokenRegion := checkToken(client, *base)
	fmt.Printf("{\"check\":\"token\",\"musicTokenLen\":%d,\"region\":%q}\n", tokenLen, tokenRegion)
	ok = ok && tokenLen > 0

	if *doWeb {
		lyricsLen := checkLyrics(client, *base, *adam)
		fmt.Printf("{\"check\":\"lyrics\",\"bytes\":%d}\n", lyricsLen)
		ok = ok && lyricsLen > 0
	}

	master := getM3U8(client, *base, *adam)
	fmt.Printf("{\"check\":\"m3u8\",\"urlLen\":%d,\"https\":%t}\n", len(master), strings.HasPrefix(master, "https://"))
	ok = ok && strings.HasPrefix(master, "https://")

	lanes, err := gt.DeviceLanes(client, master, *adam, *segment)
	if err != nil {
		fmt.Printf("{\"check\":\"lanes\",\"error\":%q}\n", err.Error())
		os.Exit(1)
	}
	for _, lane := range lanes {
		// Each lane carries its own key URI and its own segment: the prefetch
		// lane is segment 0, the track lane is the requested segment.
		if strings.HasSuffix(lane.Name, "-track") && lane.Segment.Index != *segment {
			continue
		}
		res := verifyLane(client, *base, *work, lane, *samples, *order, *dumpCT)
		fmt.Println(res)
		ok = ok && res.ok()
	}

	if *doWeb {
		if webLen, err := gt.CheckWebPlayback(client, *base, *adam, *work); err != nil {
			if errors.Is(err, gt.ErrNotAvailable) {
				fmt.Printf("{\"check\":\"webplayback\",\"available\":false}\n")
			} else {
				fmt.Printf("{\"check\":\"webplayback\",\"error\":%q}\n", err.Error())
				ok = false
			}
		} else {
			fmt.Printf("{\"check\":\"webplayback\",\"urlLen\":%d,\"https\":%t}\n",
				webLen, strings.HasPrefix(readWebPlayback(*work), "https://"))
			ok = ok && webLen > 0
			if *doLicense {
				res, err := gt.CheckLicense(client, *base, *adam, *work)
				if err != nil {
					fmt.Printf("{\"check\":\"license\",\"error\":%q}\n", err.Error())
					ok = false
				} else {
					b, _ := json.Marshal(res)
					fmt.Println(string(b))
					ok = ok && res.Pass
				}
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

// readWebPlayback returns the signed URL the license check stored.  Only its
// scheme and length are ever printed.
func readWebPlayback(work string) string {
	b, err := os.ReadFile(filepath.Join(work, "webplayback.url"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

type statusInfo struct {
	code    int
	regions []string
	nameLen int
}

func checkStatus(client *http.Client, base string) statusInfo {
	env, err := gt.EnvelopeGet(client, base+"/status")
	if err != nil {
		fmt.Printf("{\"check\":\"status\",\"error\":%q}\n", err.Error())
		return statusInfo{code: -1}
	}
	var data struct {
		Regions []string `json:"regions"`
		Name    string   `json:"name"`
	}
	_ = json.Unmarshal(env.Data, &data)
	return statusInfo{code: env.Code, regions: data.Regions, nameLen: len(data.Name)}
}

func checkToken(client *http.Client, base string) (int, string) {
	env, err := gt.EnvelopeGet(client, base+"/token")
	if err != nil {
		return 0, ""
	}
	var data struct {
		Region     string `json:"region"`
		MusicToken string `json:"music_token"`
	}
	_ = json.Unmarshal(env.Data, &data)
	return len(data.MusicToken), data.Region
}

func checkLyrics(client *http.Client, base, adam string) int {
	env, err := gt.EnvelopeGet(client, base+"/lyrics?adamId="+adam+"&language=en-US&syllable=true")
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
	env, err := gt.EnvelopeGet(client, base+"/m3u8?adamId="+adam)
	if err != nil {
		return ""
	}
	var data struct {
		M3U8 string `json:"m3u8"`
	}
	_ = json.Unmarshal(env.Data, &data)
	return data.M3U8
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
	PlausibleNat   int    `json:"plausibleNative"`
	RepeatStable   *bool  `json:"repeatStable,omitempty"`
	UnchangedFirst bool   `json:"unchangedFirst"`
	Error          string `json:"error,omitempty"`
}

func (r laneResult) ok() bool {
	return r.Error == "" && r.Samples > 0 && r.Mismatches == 0 && r.Verified == r.Samples
}

func (r laneResult) String() string {
	b, _ := json.Marshal(r)
	return string(b)
}

// fetchTemplate asks /key for this lane and returns the Temari template plus
// the sizes the harness reports.  The body is written to the private work
// directory only.
func fetchTemplate(client *http.Client, base string, l gt.Lane, work string) (template, int, int, error) {
	keyURL := base + "/key?" + url.Values{"adamId": {l.Adam}, "uri": {l.KeyURI}}.Encode()
	env, err := gt.EnvelopeGet(client, keyURL)
	if err != nil {
		return template{}, 0, 0, fmt.Errorf("key request failed: %w", err)
	}
	if env.Code != 0 {
		return template{}, 0, 0, fmt.Errorf("key code %d", env.Code)
	}
	if work != "" {
		if err := os.WriteFile(filepath.Join(work, "key-"+l.Name+".json"), env.Data, 0o600); err != nil {
			return template{}, 0, 0, fmt.Errorf("key write failed: %w", err)
		}
	}
	var kd struct {
		ContentKey string `json:"contentKey"`
		Ctx        string `json:"ctx"`
		State      string `json:"state"`
	}
	if err := json.Unmarshal(env.Data, &kd); err != nil {
		return template{}, 0, 0, errors.New("key json invalid")
	}
	tmpl, err := fairplay.ParseTemplate(env.Data)
	if err != nil {
		return template{}, 0, 0, fmt.Errorf("template parse failed: %w", err)
	}
	return template{tmpl}, len(kd.ContentKey), len(kd.Ctx) + len(kd.State), nil
}

// template wraps the pure-Go Temari template so the call sites stay readable.
type template struct{ t *fairplay.Template }

func (t template) decrypt(ct []byte) []byte {
	out := bytes.Clone(ct)
	t.t.DecryptSample(out)
	return out
}

func verifyLane(client *http.Client, base, work string, l gt.Lane, limit int, order, dumpCT string) laneResult {
	res := laneResult{Check: "decrypt-sample", Lane: l.Name, Codec: l.Codec, Segment: l.Segment.Index}

	// 1. Extract the encrypted samples first: the media is a static CDN object,
	// so it does not depend on either license acquisition below.
	samples, err := gt.ExtractSamples(client, l, limit)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.Samples = len(samples)

	if dumpCT != "" && len(samples) > 0 {
		// Ciphertext is media data, not key material; the harness needs it to
		// run the native decryptor on the main thread.
		if err := gt.WritePrivate(filepath.Join(dumpCT, l.Name+"-sample0.ct"), samples[0]); err != nil {
			res.Error = "ciphertext dump failed"
			return res
		}
	}

	// 2. Optionally decrypt before any /key capture.  A /key capture refreshes
	// the playback lease, so this ordering separates "the first acquisition
	// matches the media" from "a later acquisition stopped matching".
	var early [][]byte
	if order == "native-first" {
		for _, ct := range samples {
			got, decErr := gt.DecryptSample(client, base, l.Adam, l.KeyURI, ct)
			if decErr != nil {
				res.Error = "early decrypt failed: " + decErr.Error()
				return res
			}
			early = append(early, got)
		}
	}

	// 3. /key: native template for this lane, kept privately for the Temari
	// reference decryption.
	tmpl, keyBytes, tmplBytes, err := fetchTemplate(client, base, l, work)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.KeyBytes = keyBytes
	res.TemplateBytes = tmplBytes

	// 4. Compare every sample against pure-Go Temari with that template.
	// /decrypt-sample decrypts the 16-byte-aligned prefix and returns exactly
	// that prefix; the short unaligned tail stays as-is in the caller's buffer,
	// so compare the aligned prefix and check the tail separately.
	for i, ct := range samples {
		wantFull := tmpl.decrypt(ct)
		aligned := len(ct) &^ 15
		want := wantFull[:aligned]
		if len(wantFull) != aligned && !bytes.Equal(wantFull[aligned:], ct[aligned:]) {
			// Temari must leave the tail untouched, otherwise the comparison
			// below would be against a different contract.
			res.Error = "temari changed the unaligned tail"
			return res
		}
		if gt.Plausible(l.Codec, wantFull) {
			res.Plausible++
		}
		var got []byte
		if early != nil {
			got = early[i]
		} else {
			got, err = gt.DecryptSample(client, base, l.Adam, l.KeyURI, ct)
			if err != nil {
				res.Error = "decrypt-sample request failed: " + err.Error()
				return res
			}
		}
		if gt.Plausible(l.Codec, got) {
			res.PlausibleNat++
		}
		if i == 0 {
			again, err2 := gt.DecryptSample(client, base, l.Adam, l.KeyURI, ct)
			stable := err2 == nil && bytes.Equal(again, got)
			res.RepeatStable = &stable
			if bytes.Equal(got, ct) {
				res.UnchangedFirst = true
			}
		}
		if !bytes.Equal(got, want) {
			res.Mismatches++
			fmt.Printf("{\"check\":\"mismatch\",\"lane\":%q,\"sample\":%d,\"nativeSha\":%q,\"temariSha\":%q}\n",
				l.Name, i, gt.Hash(got), gt.Hash(want))
			continue
		}
		res.Verified++
	}
	return res
}
