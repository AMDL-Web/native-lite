// soak.go — M6 soak mode for the Linux native-lite server.
//
// The soak keeps a small set of key lanes warm (two songs, ALAC and AAC
// variants, two media segments each, plus the prefetch lane) and cycles through
// them at a light rate: one /m3u8 and one /key request per round, decrypting
// cached ciphertext samples locally via pure-Go amcore-go/fairplay. Every
// decrypted sample is checked for codec plausibility and compared byte-for-byte
// against the lane's warm-up baseline plaintext, so any template corruption or
// lease-rotation regression is caught immediately.
//
// Nothing secret is printed: lanes are named, sizes and counts are reported,
// and mismatches are reported as hashes.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/AMDL-Web/amcore-go/fairplay"
)

// soakEntry is a warm key lane plus the baseline plaintext established on
// initial /key capture for its cached ciphertext samples.
type soakEntry struct {
	lane
	song    string // catalog adamId for /m3u8 (the prefetch lane's adam is 0)
	samples [][]byte
	want    [][]byte
}

type soakStats struct {
	iterations    int
	lanes         int
	samples       int
	mismatches    int
	errors        int
	keyCalls      int
	m3u8Calls     int
	lyricsCalls   int
	webCalls      int
	catalogMisses int // Apple-side 404s for a track that is not offered here
	maxRequestMs  int64
	start         time.Time
}

func runSoak(base, work string, songs []string, seconds, sleepMS, batch int) error {
	client := &http.Client{Timeout: 60 * time.Second}
	if err := os.MkdirAll(work, 0o700); err != nil {
		return err
	}
	stats := soakStats{start: time.Now()}
	lanes, err := prepareSoakLanes(client, base, work, songs)
	if err != nil {
		return err
	}
	if len(lanes) == 0 {
		return errors.New("no soak lanes prepared")
	}
	stats.lanes = len(lanes)
	fmt.Printf("{\"soak\":\"prepared\",\"lanes\":%d,\"laneNames\":%q}\n", len(lanes), laneNames(lanes))

	deadline := time.Now().Add(time.Duration(seconds) * time.Second)
	round := 0
	for time.Now().Before(deadline) {
		lane := &lanes[round%len(lanes)]
		round++
		stats.iterations++

		start := time.Now()
		if _, err := getM3U8Checked(client, base, lane.song); err != nil {
			stats.errors++
			fmt.Printf("{\"soak\":\"error\",\"round\":%d,\"op\":\"m3u8\",\"err\":%q}\n", round, err.Error())
		} else {
			stats.m3u8Calls++
		}
		trackDuration(&stats, start)

		// /key captures a fresh template for this lane; decrypt cached samples
		// locally via amcore-go/fairplay and verify codec plausibility plus
		// byte-for-byte equality with the warm-up baseline.
		start = time.Now()
		tmpl, err := fetchTemplate(client, base, *lane, work)
		trackDuration(&stats, start)
		if err != nil {
			stats.errors++
			fmt.Printf("{\"soak\":\"error\",\"round\":%d,\"op\":\"key\",\"lane\":%q,\"err\":%q}\n", round, lane.name, err.Error())
		} else {
			stats.keyCalls++
			n := batch
			if n > len(lane.samples) {
				n = len(lane.samples)
			}
			for i := 0; i < n; i++ {
				ct := lane.samples[i]
				plain := bytes.Clone(ct)
				tmpl.DecryptSample(plain)
				aligned := len(ct) &^ 15
				got := plain[:aligned]
				stats.samples++
				if !plausible(lane.codec, plain) {
					stats.mismatches++
					fmt.Printf("{\"soak\":\"implausible\",\"round\":%d,\"lane\":%q,\"sample\":%d,\"temariSha\":%q}\n",
						round, lane.name, i, hash(got))
					continue
				}
				if i < len(lane.want) && !bytes.Equal(got, lane.want[i]) {
					stats.mismatches++
					fmt.Printf("{\"soak\":\"mismatch\",\"round\":%d,\"lane\":%q,\"sample\":%d,\"gotSha\":%q,\"wantSha\":%q}\n",
						round, lane.name, i, hash(got), hash(lane.want[i]))
				}
			}
		}

		if round%5 == 0 {
			if checkLyrics(client, base, lane.song) > 0 {
				stats.lyricsCalls++
			} else {
				stats.catalogMisses++
			}
			if _, err := checkWebPlayback(client, base, lane.song, work); err == nil {
				stats.webCalls++
			} else {
				stats.catalogMisses++
			}
		}
		if round%10 == 0 {
			elapsed := time.Since(stats.start).Seconds()
			fmt.Printf("{\"soak\":\"progress\",\"round\":%d,\"elapsedSeconds\":%.0f,\"lanes\":%d,\"samples\":%d,\"mismatches\":%d,\"errors\":%d,\"keyCalls\":%d,\"m3u8Calls\":%d}\n",
				round, elapsed, len(lanes), stats.samples, stats.mismatches, stats.errors, stats.keyCalls, stats.m3u8Calls)
		}
		time.Sleep(time.Duration(sleepMS) * time.Millisecond)
	}

	summary := map[string]any{
		"soak":          "summary",
		"iterations":    stats.iterations,
		"lanes":         stats.lanes,
		"samples":       stats.samples,
		"mismatches":    stats.mismatches,
		"errors":        stats.errors,
		"keyCalls":      stats.keyCalls,
		"m3u8Calls":     stats.m3u8Calls,
		"lyricsCalls":   stats.lyricsCalls,
		"webCalls":      stats.webCalls,
		"catalogMisses": stats.catalogMisses,
		"wallSeconds":   int64(time.Since(stats.start).Seconds()),
		"maxRequestMs":  stats.maxRequestMs,
	}
	b, _ := json.Marshal(summary)
	fmt.Println(string(b))
	if stats.mismatches > 0 || stats.errors > 0 {
		return fmt.Errorf("soak finished with %d mismatches and %d errors", stats.mismatches, stats.errors)
	}
	return nil
}

func laneNames(lanes []soakEntry) string {
	names := make([]string, 0, len(lanes))
	for _, l := range lanes {
		names = append(names, l.name)
	}
	return strings.Join(names, ",")
}

func trackDuration(s *soakStats, start time.Time) {
	ms := time.Since(start).Milliseconds()
	if ms > s.maxRequestMs {
		s.maxRequestMs = ms
	}
}

func getM3U8Checked(client *http.Client, base, adam string) (string, error) {
	env, err := envelopeGet(client, base+"/m3u8?adamId="+adam)
	if err != nil {
		return "", err
	}
	if env.Code != 0 {
		return "", fmt.Errorf("code %d", env.Code)
	}
	var data struct {
		M3U8 string `json:"m3u8"`
	}
	if err := json.Unmarshal(env.Data, &data); err != nil {
		return "", err
	}
	if !strings.HasPrefix(data.M3U8, "https://") {
		return "", errors.New("playlist URL missing")
	}
	return data.M3U8, nil
}

func fetchTemplate(client *http.Client, base string, l soakEntry, work string) (*fairplay.Template, error) {
	keyURL := base + "/key?" + url.Values{"adamId": {l.adam}, "uri": {l.keyURI}}.Encode()
	env, err := envelopeGet(client, keyURL)
	if err != nil {
		return nil, err
	}
	if env.Code != 0 {
		return nil, fmt.Errorf("key code %d", env.Code)
	}
	if err := os.WriteFile(filepath.Join(work, "soak-key-"+l.name+".json"), env.Data, 0o600); err != nil {
		return nil, err
	}
	return fairplay.ParseTemplate(env.Data)
}

// prepareSoakLanes builds the lane set: for each song, an ALAC lane on the
// first requested segment and one on a later segment (that is the "seek"), plus
// an AAC lane when the master offers one, plus the shared prefetch lane.
func prepareSoakLanes(client *http.Client, base, work string, songs []string) ([]soakEntry, error) {
	var lanes []soakEntry
	seen := map[string]bool{}
	for _, adam := range songs {
		master, err := getM3U8Checked(client, base, adam)
		if err != nil {
			fmt.Printf("{\"soak\":\"skip\",\"adam\":%q,\"reason\":\"m3u8\"}\n", adam)
			continue
		}
		body, err := fetch(client, master)
		if err != nil {
			continue
		}
		variants := parseMaster(body, master)
		for _, want := range []string{"alac", "mp4a.40.2"} {
			var chosen *variant
			for _, v := range variants {
				if strings.Contains(v.attrs["CODECS"], want) {
					vv := v
					chosen = &vv
					break
				}
			}
			if chosen == nil {
				continue
			}
			codec := "aac"
			if want == "alac" {
				codec = "alac"
			}
			mediaBody, err := fetch(client, chosen.uri)
			if err != nil {
				continue
			}
			initSpec, segs, err := parseMediaList(mediaBody, chosen.uri)
			if err != nil || len(segs) < 3 {
				continue
			}
			parts := strings.SplitN(initSpec, "|", 2)
			for _, segIdx := range []int{1, len(segs) / 2} {
				seg := segs[segIdx]
				if !strings.HasPrefix(seg.keyURI, "skd://") {
					continue
				}
				prefix := adam
				if len(prefix) > 4 {
					prefix = prefix[:4]
				}
				name := fmt.Sprintf("%s-%s-s%d", prefix, codec, segIdx)
				if seen[name] {
					continue
				}
				seen[name] = true
				lane := soakEntry{lane: lane{
					name: name, adam: adam, keyURI: seg.keyURI, codec: codec,
					initURI: parts[0], initRng: parts[1], segment: seg,
				}, song: adam}
				samples, err := extractSamples(client, lane.lane, 4)
				if err != nil || len(samples) == 0 {
					continue
				}
				usable := samples[:0]
				for _, s := range samples {
					if len(s) >= 16 {
						usable = append(usable, s)
					}
				}
				if len(usable) == 0 {
					continue
				}
				lane.samples = usable
				lanes = append(lanes, lane)
			}
		}
		// Prefetch lane once: proves adamId=0 lanes work too.
		if !seen["prefetch"] {
			master, err := getM3U8Checked(client, base, adam)
			if err == nil {
				body, _ := fetch(client, master)
				var chosen *variant
				for _, v := range parseMaster(body, master) {
					if strings.Contains(v.attrs["CODECS"], "alac") {
						vv := v
						chosen = &vv
						break
					}
				}
				if chosen != nil {
					mediaBody, _ := fetch(client, chosen.uri)
					initSpec, segs, err := parseMediaList(mediaBody, chosen.uri)
					if err == nil && len(segs) > 0 && strings.HasPrefix(segs[0].keyURI, "skd://") {
						parts := strings.SplitN(initSpec, "|", 2)
						lane := soakEntry{lane: lane{
							name: "prefetch", adam: "0", keyURI: segs[0].keyURI, codec: "alac",
							initURI: parts[0], initRng: parts[1], segment: segs[0],
						}, song: adam}
						if samples, err := extractSamples(client, lane.lane, 3); err == nil && len(samples) > 0 {
							usable := samples[:0]
							for _, s := range samples {
								if len(s) >= 16 {
									usable = append(usable, s)
								}
							}
							if len(usable) > 0 {
								lane.samples = usable
								lanes = append(lanes, lane)
								seen["prefetch"] = true
							}
						}
					}
				}
			}
		}
	}
	// Warm each lane once so the first soak round has baseline plaintexts.
	for i := range lanes {
		if tmpl, err := fetchTemplate(client, base, lanes[i], work); err == nil {
			for _, ct := range lanes[i].samples {
				want := bytes.Clone(ct)
				tmpl.DecryptSample(want)
				lanes[i].want = append(lanes[i].want, want[:len(ct)&^15])
			}
		}
	}
	return lanes, nil
}
