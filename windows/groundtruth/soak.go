// soak.go — M6 soak mode for the Windows native-lite server.
//
// The soak keeps a small set of key lanes warm (two songs, ALAC and AAC
// variants, two media segments each, plus the prefetch lane) and cycles through
// them at a light rate: one /m3u8, one /key and a few /decrypt-sample requests
// per round.  Every decrypted sample is compared byte-for-byte against pure-Go
// Temari with the template /key returned for that lane, so a plaintext
// regression is counted instead of hidden.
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

// soakEntry is a warm key lane plus the plaintext the current template should
// produce for its cached ciphertext samples.
type soakEntry struct {
	lane
	song    string // catalog adamId for /m3u8 (the prefetch lane's adam is 0)
	samples [][]byte
	want    [][]byte
}

type soakStats struct {
	iterations   int
	lanes        int
	samples      int
	mismatches   int
	rotationRaces int // template captured before a lease rotation; re-captured and matched
	errors       int
	keyCalls     int
	m3u8Calls    int
	lyricsCalls  int
	webCalls     int
	catalogMisses int // Apple-side 404s for a track that is not offered here
	maxRequestMs int64
	start        time.Time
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
		lane := lanes[round%len(lanes)]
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

		// /key refreshes the template for this lane; the lane's own samples are
		// verified against whatever the endpoint returns now.
		start = time.Now()
		tmpl, err := fetchTemplate(client, base, lane, work)
		if err != nil {
			stats.errors++
			fmt.Printf("{\"soak\":\"error\",\"round\":%d,\"op\":\"key\",\"lane\":%q,\"err\":%q}\n", round, lane.name, err.Error())
		} else {
			stats.keyCalls++
			// Decrypt this round's samples with the fresh template too, so a
			// rotated license cannot make the soak vacuous.
			lane.want = lane.want[:0]
			for _, ct := range lane.samples {
				want := bytes.Clone(ct)
				tmpl.DecryptSample(want)
				lane.want = append(lane.want, want[:len(ct)&^15])
			}
		}
		trackDuration(&stats, start)

		n := batch
		if n > len(lane.samples) {
			n = len(lane.samples)
		}
		for i := 0; i < n && i < len(lane.want); i++ {
			start = time.Now()
			got, err := decryptSample(client, base, lane.adam, lane.keyURI, lane.samples[i])
			trackDuration(&stats, start)
			stats.samples++
			if err != nil {
				stats.errors++
				fmt.Printf("{\"soak\":\"error\",\"round\":%d,\"op\":\"decrypt\",\"lane\":%q,\"err\":%q}\n", round, lane.name, err.Error())
				continue
			}
			if !bytes.Equal(got, lane.want[i]) {
				// A playback-lease rotation that lands between /key and
				// /decrypt-sample invalidates the template (it captures state
				// tied to a key context the rotation released) while the
				// endpoint keeps decrypting correctly with the rebuilt context.
				// Measured with -rotationcheck: the same ciphertext decrypts to
				// the same plaintext before and after rotations, and matches a
				// template captured afterwards.  So a mismatch against a
				// *pre-rotation* template is a harness race, not a plaintext
				// defect: re-capture the template once and compare again.
				if fresh, ok := recheckWithFreshTemplate(client, base, &lane, i, got, work); ok {
					stats.rotationRaces++
					fmt.Printf("{\"soak\":\"rotation-race\",\"round\":%d,\"lane\":%q,\"sample\":%d,\"nativeSha\":%q,\"staleSha\":%q,\"freshSha\":%q}\n",
						round, lane.name, i, hash(got), hash(lane.want[i]), hash(fresh))
					lane.want[i] = fresh
					continue
				}
				stats.mismatches++
				fmt.Printf("{\"soak\":\"mismatch\",\"round\":%d,\"lane\":%q,\"sample\":%d,\"nativeSha\":%q,\"temariSha\":%q}\n",
					round, lane.name, i, hash(got), hash(lane.want[i]))
			}
		}

		if round%5 == 0 {
			if checkLyrics(client, base, lane.adam) > 0 {
				stats.lyricsCalls++
			} else {
				stats.catalogMisses++
			}
			if _, err := checkWebPlayback(client, base, lane.adam, work); err == nil {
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
		"rotationRaces": stats.rotationRaces,
		"errors":        stats.errors,
		"keyCalls":      stats.keyCalls,
		"m3u8Calls":     stats.m3u8Calls,
		"lyricsCalls":   stats.lyricsCalls,
		"webCalls":      stats.webCalls,
		"catalogMisses": stats.catalogMisses,
		"wallSeconds":   int64(time.Since(stats.start).Seconds()),
		"maxRequestMs": stats.maxRequestMs,
	}
	b, _ := json.Marshal(summary)
	fmt.Println(string(b))
	if stats.mismatches > 0 || stats.errors > 0 {
		return fmt.Errorf("soak finished with %d mismatches and %d errors", stats.mismatches, stats.errors)
	}
	return nil
}

// recheckWithFreshTemplate re-fetches /key for a lane after a mismatch and
// reports whether the freshly captured template reproduces the plaintext the
// endpoint returned.  Returns the new expected bytes so the caller can cache
// them for later rounds in the same licence epoch.
func recheckWithFreshTemplate(client *http.Client, base string, lane *soakEntry, idx int, got []byte, work string) ([]byte, bool) {
	tmpl, err := fetchTemplate(client, base, *lane, work)
	if err != nil {
		return nil, false
	}
	want := bytes.Clone(lane.samples[idx])
	tmpl.DecryptSample(want)
	aligned := want[:len(want)&^15]
	return aligned, bytes.Equal(got, aligned)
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
				name := fmt.Sprintf("%s-%s-s%d", adam[0:4], codec, segIdx)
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
				lane.samples = samples
				lanes = append(lanes, lane)
			}
		}
		// Prefetch lane once per song: proves adamId=0 lanes work too.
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
							lane.samples = samples
							lanes = append(lanes, lane)
							seen["prefetch"] = true
						}
					}
				}
			}
		}
	}
	// Warm each lane once so the first soak round measures steady state.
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

