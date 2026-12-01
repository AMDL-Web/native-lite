// native-lite Windows groundtruth harness.
//
// Drives a running native-lite server over loopback and proves what
// docs/native-backend.md requires of the Windows backend:
//
//   - /status (including capabilities.key and keyEpoch), /token (including
//     refreshed_at and next_refresh_at), /lyrics, /m3u8, /webplayback answer
//     in the wrapper-lite envelope;
//   - /key returns an x86_64 template that pure-Go amcore-go/fairplay decrypts
//     into plausible media, leaves unaligned tails untouched, differs from
//     ciphertext, matches a second /key capture byte-for-byte, and matches a
//     private oracle (-oracle) byte-for-byte when provided;
//   - /license completes a real Widevine L3 exchange whose KID matches the
//     /webplayback playlist;
//   - -soak runs the M6 soak, -rotationcheck proves /key + amcore-go/fairplay
//     plaintext is byte-identical across a playback-lease rotation.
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
	"os"
	"path/filepath"
	"strings"
	"time"

	gt "native-lite/common/groundtruth"
)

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
	rotationWait := flag.Int("rotationcheck", 0, "wait this many seconds between two /key captures of the same ciphertext (lease-rotation correctness)")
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
		res := verifyLane(client, *base, *work, *oracle, lane, *samples, *dumpCT)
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
	code     int
	regions  []string
	nameLen  int
	keyCap   bool
	keyEpoch int64
}

func checkStatus(client *http.Client, base string) statusInfo {
	env, err := gt.EnvelopeGet(client, base+"/status")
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
	keyCap := data.Capabilities != nil && data.Capabilities.Key
	return statusInfo{
		code:     env.Code,
		regions:  data.Regions,
		nameLen:  len(data.Name),
		keyCap:   keyCap,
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
	env, err := gt.EnvelopeGet(client, base+"/token")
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
	Arch           string `json:"arch,omitempty"`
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

func verifyLane(client *http.Client, base, work, oracleDir string, l gt.Lane, limit int, dumpCT string) laneResult {
	res := laneResult{Check: "key-decrypt", Lane: l.Name, Codec: l.Codec, Segment: l.Segment.Index}

	samples, err := gt.ExtractSamples(client, l, limit)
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
		if err := gt.WritePrivate(filepath.Join(dumpCT, l.Name+"-sample0.ct"), usable[0]); err != nil {
			res.Error = "ciphertext dump failed"
			return res
		}
	}

	keyPath := filepath.Join(work, "key-"+l.Name+".json")
	keyRes, err := gt.FetchKeyTemplate(client, base, l.Adam, l.KeyURI, keyPath)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.Arch = keyRes.Arch
	res.KeyBytes = keyRes.KeyBytes
	res.TemplateBytes = keyRes.TemplateBytes

	var oraclePlain []byte
	if oracleDir != "" {
		if raw, readErr := os.ReadFile(filepath.Join(oracleDir, l.Song+"-"+l.Name+".pt")); readErr == nil {
			oraclePlain = raw
			res.Oracle = true
		}
	}

	for i, ct := range usable {
		plain, aligned, err := gt.DecryptWithTemplate(keyRes.Template, ct)
		if err != nil {
			res.Error = err.Error()
			return res
		}
		got := plain[:aligned]
		if gt.Plausible(l.Codec, plain) {
			res.Plausible++
		} else {
			res.Mismatches++
			fmt.Printf("{\"check\":\"implausible\",\"lane\":%q,\"sample\":%d,\"sha\":%q}\n",
				l.Name, i, gt.Hash(got))
			continue
		}
		if i == 0 {
			if bytes.Equal(got, ct[:aligned]) {
				res.UnchangedFirst = true
			}
			// Re-fetch /key and verify a second template capture decrypts
			// sample 0 byte-for-byte identically.
			secondKey, err2 := gt.FetchKeyTemplate(client, base, l.Adam, l.KeyURI, "")
			stable := false
			if err2 == nil {
				if plain2, aligned2, err3 := gt.DecryptWithTemplate(secondKey.Template, ct); err3 == nil {
					stable = aligned2 == aligned && bytes.Equal(plain2[:aligned2], got)
				}
			}
			res.RepeatStable = &stable
			if oraclePlain != nil {
				if bytes.Equal(got, oraclePlain) {
					res.VerifiedOracle++
				} else {
					res.Mismatches++
					fmt.Printf("{\"check\":\"oracleMismatch\",\"lane\":%q,\"temariSha\":%q,\"oracleSha\":%q}\n",
						l.Name, gt.Hash(got), gt.Hash(oraclePlain))
					continue
				}
			}
		}
		res.Verified++
	}
	return res
}
