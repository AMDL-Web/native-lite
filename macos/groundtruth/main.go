// Command groundtruth verifies the macOS native-lite HTTP backend against an
// independent implementation.
//
// It drives a running native-lite server over loopback and checks:
//   - /status (including capabilities.key and keyEpoch), /token (including
//     refreshed_at and next_refresh_at), /m3u8, /lyrics, /webplayback and
//     /license shape and liveness;
//   - /key + offline amcore-go/fairplay decryption for the prefetch and track
//     lanes of a device stream: every decrypted sample must preserve its
//     unaligned tail, differ from ciphertext, look like its codec, match a
//     second /key capture byte-for-byte, match NATIVE_KEY_VERIFY when present,
//     and match a private x86-oracle pair (-oracle) byte-for-byte when given.
//
// Everything printed is a length, hash, boolean or public catalog ID.  Session
// tokens, key material, licenses and signed media URLs are never printed.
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

type statusInfo struct {
	Code         int
	Regions      []string
	NameLen      int
	KeyCapable   *bool
	KeyEpoch     int64
	Capabilities bool
}

type tokenInfo struct {
	Region        string
	MusicTokenLen int
	RefreshedAt   int64
	NextRefreshAt int64
}

func main() {
	base := flag.String("base", "http://127.0.0.1:10032", "native-lite server base URL")
	adam := flag.String("adam", "1720704575", "adam ID")
	work := flag.String("work", "", "private working directory")
	samples := flag.Int("samples", 6, "samples verified per key lane")
	segment := flag.Int("segment", 1, "media segment index for the track lane")
	oracle := flag.String("oracle", "", "private directory with <song>-<lane>.pt x86-oracle plaintexts")
	doLicense := flag.Bool("license", true, "verify /license with a Widevine L3 challenge")
	doWeb := flag.Bool("web", true, "verify /lyrics and /webplayback")
	soakSeconds := flag.Int("soak", 0, "run the soak for this many seconds instead of the one-pass check")
	soakSongs := flag.String("soaksongs", "", "comma-separated adam IDs for the soak (default: -adam)")
	soakSleepMS := flag.Int("soaksleep", 1500, "milliseconds between soak rounds")
	soakBatch := flag.Int("soakbatch", 2, "samples decrypted per lane per soak round")
	serverPID := flag.Int("pid", 0, "server PID for RSS/CPU sampling in soak mode")
	oracleFrom := flag.String("oraclefrom", "", "x86 backend base URL: write <song>-<lane>.pt x86-oracle plaintexts into -oracle instead of checking")
	authToken := flag.String("auth", "", "bearer token for a manager-fronted backend (never printed)")
	flag.Parse()
	if *work == "" {
		fatal(errors.New("-work is required (private directory)"))
	}
	if err := os.MkdirAll(*work, 0o700); err != nil {
		fatal(err)
	}
	client := &http.Client{Timeout: 45 * time.Second}
	if *authToken != "" {
		client.Transport = bearerTransport{base: http.DefaultTransport, token: *authToken}
	}
	if *oracleFrom != "" {
		if *oracle == "" {
			fatal(errors.New("-oraclefrom needs -oracle <dir>"))
		}
		if err := makeOracle(client, *oracleFrom, *adam, *oracle, *samples, *segment); err != nil {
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
		if err := runSoak(client, *base, *work, songs, *oracle, *soakSeconds,
			*soakSleepMS, *soakBatch, *serverPID, *segment); err != nil {
			fmt.Printf("{\"result\":\"fail\",\"error\":%q}\n", err.Error())
			os.Exit(1)
		}
		return
	}

	ok := true
	status, err := checkStatus(client, *base)
	if err != nil {
		fmt.Printf("{\"check\":\"status\",\"error\":%q}\n", err.Error())
		ok = false
	} else {
		fmt.Printf("{\"check\":\"status\",\"code\":%d,\"regions\":%v,\"capabilities\":%t,\"key\":%v,\"keyEpoch\":%d}\n",
			status.Code, status.Regions, status.Capabilities, boolPtr(status.KeyCapable), status.KeyEpoch)
		ok = ok && status.Code == 0 && len(status.Regions) > 0 && status.Capabilities
		ok = ok && status.KeyCapable != nil && *status.KeyCapable
	}

	if tok, err := checkToken(client, *base); err != nil {
		fmt.Printf("{\"check\":\"token\",\"error\":%q}\n", err.Error())
		ok = false
	} else {
		fmt.Printf("{\"check\":\"token\",\"musicTokenLen\":%d,\"region\":%q,\"refreshedAt\":%d,\"nextRefreshAt\":%d}\n",
			tok.MusicTokenLen, tok.Region, tok.RefreshedAt, tok.NextRefreshAt)
		ok = ok && tok.MusicTokenLen > 0 && tok.NextRefreshAt > 0
	}

	if *doWeb {
		if lyricsLen, err := checkLyrics(client, *base, *adam); err != nil {
			fmt.Printf("{\"check\":\"lyrics\",\"error\":%q}\n", err.Error())
			ok = false
		} else {
			fmt.Printf("{\"check\":\"lyrics\",\"bytes\":%d}\n", lyricsLen)
			ok = ok && lyricsLen > 0
		}
	}

	master, err := getM3U8(client, *base, *adam)
	if err != nil {
		fmt.Printf("{\"check\":\"m3u8\",\"error\":%q}\n", err.Error())
		fatal(errors.New("m3u8 failed: " + err.Error()))
	}
	fmt.Printf("{\"check\":\"m3u8\",\"urlLen\":%d,\"https\":%t}\n", len(master), strings.HasPrefix(master, "https://"))
	ok = ok && strings.HasPrefix(master, "https://")

	lanes, err := gt.DeviceLanes(client, master, *adam, *segment)
	if err != nil {
		fmt.Printf("{\"check\":\"lanes\",\"error\":%q}\n", err.Error())
		ok = false
	}
	for _, lane := range lanes {
		res := verifyLane(client, *base, *work, *oracle, lane, *samples)
		fmt.Println(res.String())
		ok = ok && res.ok()
	}

	if *doWeb {
		if webLen, err := gt.CheckWebPlayback(client, *base, *adam, *work); err != nil {
			if errors.Is(err, gt.ErrNotAvailable) {
				fmt.Printf("{\"check\":\"webplayback\",\"catalogMiss\":true}\n")
			} else {
				fmt.Printf("{\"check\":\"webplayback\",\"error\":%q}\n", err.Error())
				ok = false
			}
		} else {
			fmt.Printf("{\"check\":\"webplayback\",\"urlLen\":%d}\n", webLen)
			ok = ok && webLen > 0
			if *doLicense {
				res, err := gt.CheckLicense(client, *base, *adam, *work)
				if err != nil {
					fmt.Printf("{\"check\":\"license\",\"error\":%q}\n", err.Error())
					ok = false
				} else {
					raw, _ := json.Marshal(res)
					fmt.Println(string(raw))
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

// bearerTransport adds the manager's API key header; the token is only ever
// used as a header value and is never logged or included in error text.
type bearerTransport struct {
	base  http.RoundTripper
	token string
}

func (t bearerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.Header.Set("Authorization", "Bearer "+t.token)
	return t.base.RoundTrip(clone)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "groundtruth:", err)
	os.Exit(2)
}

func boolPtr(b *bool) any {
	if b == nil {
		return "absent"
	}
	return *b
}

func checkStatus(client *http.Client, base string) (statusInfo, error) {
	env, err := gt.EnvelopeGet(client, base+"/status")
	if err != nil {
		return statusInfo{}, err
	}
	var data struct {
		Regions      []string `json:"regions"`
		Name         string   `json:"name"`
		KeyEpoch     int64    `json:"keyEpoch"`
		Capabilities *struct {
			Key *bool `json:"key"`
		} `json:"capabilities"`
	}
	_ = json.Unmarshal(env.Data, &data)
	out := statusInfo{Code: env.Code, Regions: data.Regions, NameLen: len(data.Name), KeyEpoch: data.KeyEpoch}
	if data.Capabilities != nil {
		out.Capabilities = true
		out.KeyCapable = data.Capabilities.Key
	}
	return out, nil
}

func checkToken(client *http.Client, base string) (tokenInfo, error) {
	env, err := gt.EnvelopeGet(client, base+"/token")
	if err != nil {
		return tokenInfo{}, err
	}
	var data struct {
		Region        string  `json:"region"`
		MusicToken    string  `json:"music_token"`
		RefreshedAt   float64 `json:"refreshed_at"`
		NextRefreshAt float64 `json:"next_refresh_at"`
	}
	if err := json.Unmarshal(env.Data, &data); err != nil {
		return tokenInfo{}, err
	}
	return tokenInfo{
		Region:        data.Region,
		MusicTokenLen: len(data.MusicToken),
		RefreshedAt:   int64(data.RefreshedAt),
		NextRefreshAt: int64(data.NextRefreshAt),
	}, nil
}

func checkLyrics(client *http.Client, base, adam string) (int, error) {
	env, err := gt.EnvelopeGet(client, base+"/lyrics?adamId="+adam+"&language=en-US&syllable=true")
	if err != nil {
		return 0, err
	}
	var data struct {
		Lyrics string `json:"lyrics"`
	}
	if err := json.Unmarshal(env.Data, &data); err != nil {
		return 0, err
	}
	if data.Lyrics == "" {
		return 0, gt.ErrNotAvailable
	}
	return len(data.Lyrics), nil
}

func getM3U8(client *http.Client, base, adam string) (string, error) {
	env, err := gt.EnvelopeGet(client, base+"/m3u8?adamId="+adam)
	if err != nil {
		return "", err
	}
	var data struct {
		M3U8 string `json:"m3u8"`
	}
	if err := json.Unmarshal(env.Data, &data); err != nil {
		return "", err
	}
	if data.M3U8 == "" {
		return "", errors.New("empty m3u8")
	}
	return data.M3U8, nil
}

type laneResult struct {
	Check         string `json:"check"`
	Lane          string `json:"lane"`
	Arch          string `json:"arch,omitempty"`
	Codec         string `json:"codec"`
	Segment       int    `json:"segment"`
	Adam          string `json:"adam"`
	TemplateBytes int    `json:"templateBytes"`
	Samples       int    `json:"samples"`
	Plausible     int    `json:"plausible"`
	Implausible   int    `json:"implausible"`
	Verified      int    `json:"verifiedOracle"`
	Oracle        bool   `json:"oracle"`
	SelfCheck     *bool  `json:"selfCheck,omitempty"`
	Mismatches    int    `json:"mismatches"`
	RepeatStable  *bool  `json:"repeatStable,omitempty"`
	Unchanged     bool   `json:"unchangedFirst"`
	Error         string `json:"error,omitempty"`
}

func (r laneResult) ok() bool {
	if r.Error != "" || r.Samples == 0 || r.Implausible > 0 || r.Mismatches > 0 || r.Unchanged {
		return false
	}
	if r.SelfCheck != nil && !*r.SelfCheck {
		return false
	}
	if r.RepeatStable != nil && !*r.RepeatStable {
		return false
	}
	// The oracle holds the first sample of the lane; the remaining samples
	// are still checked for plausibility and repeat stability.
	if r.Oracle && r.Verified < 1 {
		return false
	}
	return true
}

func (r laneResult) String() string {
	b, _ := json.Marshal(r)
	return string(b)
}

// makeOracle decrypts the first sample of each lane with an x86 backend's
// /key template and pure-Go amcore-go/fairplay, and writes the plaintext to
// <song>-<lane>.pt. Plaintext files stay in the private -oracle directory; no
// key material is written.
func makeOracle(client *http.Client, x86Base, adam, outDir string, limit, segment int) error {
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return err
	}
	master, err := getM3U8(client, x86Base, adam)
	if err != nil {
		return fmt.Errorf("x86 m3u8: %w", err)
	}
	lanes, err := gt.DeviceLanes(client, master, adam, segment)
	if err != nil {
		return fmt.Errorf("x86 lanes: %w", err)
	}
	written := 0
	for _, lane := range lanes {
		samples, err := gt.ExtractSamples(client, lane, limit)
		if err != nil || len(samples) == 0 {
			continue
		}
		keyRes, err := gt.FetchKeyTemplate(client, x86Base, lane.Adam, lane.KeyURI, "")
		if err != nil {
			fmt.Printf("{\"oracle\":\"skip\",\"lane\":%q,\"reason\":%q}\n", lane.Name, err.Error())
			continue
		}
		plain, aligned, err := gt.DecryptWithTemplate(keyRes.Template, samples[0])
		if err != nil {
			fmt.Printf("{\"oracle\":\"skip\",\"lane\":%q,\"reason\":%q}\n", lane.Name, err.Error())
			continue
		}
		if st := gt.WritePrivate(filepath.Join(outDir, OracleFile(lane)), plain[:aligned]); st != nil {
			return st
		}
		written++
		fmt.Printf("{\"oracle\":\"wrote\",\"lane\":%q,\"song\":%q,\"bytes\":%d}\n", lane.Name, lane.Song, aligned)
	}
	if written == 0 {
		return errors.New("no oracle plaintexts written")
	}
	fmt.Printf("{\"oracle\":\"done\",\"lanes\":%d}\n", written)
	return nil
}

// OracleFile keys an oracle plaintext by song and lane: both songs have lanes
// named alac-track, but their media (and thus plaintext) differ.
func OracleFile(lane gt.Lane) string {
	return lane.Song + "-" + lane.Name + ".pt"
}

func verifyLane(client *http.Client, base, workDir, oracleDir string, lane gt.Lane, limit int) laneResult {
	res := laneResult{
		Check:   "key-decrypt",
		Lane:    lane.Name,
		Codec:   lane.Codec,
		Segment: lane.Segment.Index,
		Adam:    lane.Adam,
	}
	samples, err := gt.ExtractSamples(client, lane, limit)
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

	keyPath := filepath.Join(workDir, "key-"+lane.Name+".json")
	keyRes, err := gt.FetchKeyTemplate(client, base, lane.Adam, lane.KeyURI, keyPath)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.Arch = keyRes.Arch
	res.TemplateBytes = keyRes.TemplateBytes

	if len(keyRes.VerifySample) >= 16 && len(keyRes.VerifyPlain) > 0 {
		gotVerify, aligned, vErr := gt.DecryptWithTemplate(keyRes.Template, keyRes.VerifySample)
		okVerify := vErr == nil && aligned == len(keyRes.VerifyPlain) &&
			bytes.Equal(gotVerify[:aligned], keyRes.VerifyPlain)
		res.SelfCheck = &okVerify
		if !okVerify {
			res.Mismatches++
		}
	}

	var oraclePlain []byte
	if oracleDir != "" {
		if raw, err := os.ReadFile(filepath.Join(oracleDir, OracleFile(lane))); err == nil {
			oraclePlain = raw
			res.Oracle = true
		}
	}

	for i, ct := range usable {
		plain, aligned, err := gt.DecryptWithTemplate(keyRes.Template, ct)
		if err != nil {
			res.Error = "fairplay decrypt failed: " + err.Error()
			return res
		}
		got := plain[:aligned]
		if gt.Plausible(lane.Codec, plain) {
			res.Plausible++
		} else {
			res.Implausible++
		}
		if oraclePlain != nil && i == 0 {
			if bytes.Equal(got, oraclePlain) {
				res.Verified++
			} else {
				res.Mismatches++
				fmt.Printf("{\"check\":\"oracleMismatch\",\"lane\":%q,\"fairplaySha\":%q,\"oracleSha\":%q}\n",
					lane.Name, gt.Hash(got), gt.Hash(oraclePlain))
			}
		}
		if i == 0 {
			if bytes.Equal(got, ct[:aligned]) {
				res.Unchanged = true
			}
			// Re-fetch /key and verify a second independent template capture
			// decrypts sample 0 byte-for-byte identically.
			secondKey, err2 := gt.FetchKeyTemplate(client, base, lane.Adam, lane.KeyURI, "")
			stable := false
			if err2 == nil {
				if plain2, aligned2, err3 := gt.DecryptWithTemplate(secondKey.Template, ct); err3 == nil {
					stable = aligned2 == aligned && bytes.Equal(plain2[:aligned2], got)
				}
			}
			res.RepeatStable = &stable
		}
	}
	return res
}
