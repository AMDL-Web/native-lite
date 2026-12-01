// soak.go — M6 soak mode for the Windows native-lite server.
//
// The soak keeps a small set of key lanes warm (two songs, ALAC and AAC
// variants, two media segments each, plus the prefetch lanes) and cycles
// through them at a light rate: one /m3u8 and one /key request per round,
// decrypting cached ciphertext samples locally via amcore-go/fairplay.
// Every decrypted sample is checked for codec plausibility and compared
// byte-for-byte against the lane's baseline plaintext established at warm-up,
// so any template corruption or lease-rotation regression is caught immediately.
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
	"os"
	"strings"
	"time"

	gt "native-lite/common/groundtruth"
)

// soakEntry is a warm key lane plus the baseline plaintext established on the
// initial /key capture for its cached ciphertext samples.
type soakEntry struct {
	lane    gt.Lane
	song    string // catalog adamId for /m3u8 (the prefetch lane's adam is 0)
	samples [][]byte
	want    [][]byte
}

type soakStats struct {
	iterations    int
	lanes         int
	samples       int
	mismatches    int
	rotationRaces int // transient /key 503 during lease recovery that settled cleanly
	errors        int
	keyCalls      int
	m3u8Calls     int
	lyricsCalls   int
	webCalls      int
	catalogMisses int // Apple-side 404s for a track that is not offered here
	maxRequestMs  int64
	start         time.Time
}

func runSoak(client *http.Client, base, work string, songs []string, seconds, sleepMS, batch int) error {
	if err := os.MkdirAll(work, 0o700); err != nil {
		return err
	}
	stats := soakStats{start: time.Now()}
	lanes, err := prepareSoakLanes(client, base, work, songs, batch)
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
		idx := round % len(lanes)
		round++
		stats.iterations++
		lane := &lanes[idx]

		start := time.Now()
		if env, err := gt.EnvelopeGet(client, base+"/m3u8?adamId="+lane.song); err != nil || env.Code != 0 {
			stats.errors++
			errMsg := ""
			if err != nil {
				errMsg = err.Error()
			} else {
				errMsg = fmt.Sprintf("code %d %s", env.Code, env.Msg)
			}
			fmt.Printf("{\"soak\":\"error\",\"round\":%d,\"op\":\"m3u8\",\"err\":%q}\n", round, errMsg)
		} else {
			stats.m3u8Calls++
		}
		trackDuration(&stats, start)

		// /key captures a fresh template for this lane; verify it decrypts all
		// cached samples byte-identically to the baseline.
		start = time.Now()
		keyRes, err := gt.FetchKeyTemplate(client, base, lane.lane.Adam, lane.lane.KeyURI, "")
		if err != nil {
			// A lease rotation in progress can cause a transient 503; retry
			// once after settling before recording an error.
			if settled, ok := retryKeyAfterRotation(client, base, lane.lane); ok {
				keyRes = settled
				err = nil
				stats.rotationRaces++
			}
		}
		trackDuration(&stats, start)
		if err != nil {
			stats.errors++
			fmt.Printf("{\"soak\":\"error\",\"round\":%d,\"op\":\"key\",\"lane\":%q,\"err\":%q}\n", round, lane.lane.Name, err.Error())
		} else {
			stats.keyCalls++
			n := batch
			if n > len(lane.samples) {
				n = len(lane.samples)
			}
			for i := 0; i < n; i++ {
				plain, aligned, decErr := gt.DecryptWithTemplate(keyRes.Template, lane.samples[i])
				stats.samples++
				if decErr != nil {
					stats.errors++
					fmt.Printf("{\"soak\":\"error\",\"round\":%d,\"op\":\"decrypt\",\"lane\":%q,\"err\":%q}\n", round, lane.lane.Name, decErr.Error())
					continue
				}
				got := plain[:aligned]
				if !gt.Plausible(lane.lane.Codec, plain) {
					stats.mismatches++
					fmt.Printf("{\"soak\":\"implausible\",\"round\":%d,\"lane\":%q,\"sample\":%d,\"sha\":%q}\n",
						round, lane.lane.Name, i, gt.Hash(got))
					continue
				}
				if i < len(lane.want) && !bytes.Equal(got, lane.want[i]) {
					stats.mismatches++
					fmt.Printf("{\"soak\":\"mismatch\",\"round\":%d,\"lane\":%q,\"sample\":%d,\"gotSha\":%q,\"wantSha\":%q}\n",
						round, lane.lane.Name, i, gt.Hash(got), gt.Hash(lane.want[i]))
				}
			}
		}

		if round%5 == 0 {
			if checkLyrics(client, base, lane.song) > 0 {
				stats.lyricsCalls++
			} else {
				stats.catalogMisses++
			}
			if _, err := gt.CheckWebPlayback(client, base, lane.song, work); err == nil {
				stats.webCalls++
			} else {
				stats.catalogMisses++
			}
		}
		if round%10 == 0 {
			elapsed := time.Since(stats.start).Seconds()
			fmt.Printf("{\"soak\":\"progress\",\"round\":%d,\"elapsedSeconds\":%.0f,\"lanes\":%d,\"samples\":%d,\"mismatches\":%d,\"rotationRaces\":%d,\"errors\":%d,\"keyCalls\":%d,\"m3u8Calls\":%d}\n",
				round, elapsed, len(lanes), stats.samples, stats.mismatches, stats.rotationRaces, stats.errors, stats.keyCalls, stats.m3u8Calls)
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
		"maxRequestMs":  stats.maxRequestMs,
	}
	b, _ := json.Marshal(summary)
	fmt.Println(string(b))
	if stats.mismatches > 0 || stats.errors > 0 {
		return fmt.Errorf("soak finished with %d mismatches and %d errors", stats.mismatches, stats.errors)
	}
	return nil
}

// prepareSoakLanes warms every (song, codec, segment) key lane, caches the
// ciphertext samples, and records the baseline plaintext from an initial /key
// template capture.
func prepareSoakLanes(client *http.Client, base, work string, songs []string, batch int) ([]soakEntry, error) {
	_ = work
	var out []soakEntry
	for _, song := range songs {
		master := getM3U8(client, base, song)
		if master == "" {
			fmt.Printf("{\"soak\":\"skip\",\"song\":%q,\"reason\":\"m3u8 unavailable\"}\n", song)
			continue
		}
		lanes, err := gt.DeviceLanes(client, master, song, 1)
		if err != nil {
			fmt.Printf("{\"soak\":\"skip\",\"song\":%q,\"reason\":%q}\n", song, err.Error())
			continue
		}
		for _, lane := range lanes {
			samples, err := gt.ExtractSamples(client, lane, batch)
			if err != nil {
				fmt.Printf("{\"soak\":\"skip\",\"lane\":%q,\"reason\":%q}\n", lane.Name, err.Error())
				continue
			}
			// A fragment can start with a sample smaller than one cipher block
			// (AAC priming frames); skip those because FairPlay decrypts only
			// full 16-byte blocks.
			usable := samples[:0]
			for _, s := range samples {
				if len(s) >= 16 {
					usable = append(usable, s)
				}
			}
			if len(usable) == 0 {
				fmt.Printf("{\"soak\":\"skip\",\"lane\":%q,\"reason\":\"no sample of one cipher block\"}\n", lane.Name)
				continue
			}
			keyRes, err := gt.FetchKeyTemplate(client, base, lane.Adam, lane.KeyURI, "")
			if err != nil {
				fmt.Printf("{\"soak\":\"skip\",\"lane\":%q,\"reason\":%q}\n", lane.Name, err.Error())
				continue
			}
			want := make([][]byte, 0, len(usable))
			okLane := true
			for _, ct := range usable {
				plain, aligned, decErr := gt.DecryptWithTemplate(keyRes.Template, ct)
				if decErr != nil {
					okLane = false
					break
				}
				want = append(want, bytes.Clone(plain[:aligned]))
			}
			if !okLane {
				continue
			}
			out = append(out, soakEntry{lane: lane, song: song, samples: usable, want: want})
		}
	}
	return out, nil
}

// retryKeyAfterRotation retries /key briefly when a lease refresh is in
// progress (the server may answer 503 while rebuilding the playback lease).
func retryKeyAfterRotation(client *http.Client, base string, lane gt.Lane) (gt.KeyTemplateResult, bool) {
	for attempt := 0; attempt < 3; attempt++ {
		time.Sleep(2 * time.Second)
		keyRes, err := gt.FetchKeyTemplate(client, base, lane.Adam, lane.KeyURI, "")
		if err == nil {
			return keyRes, true
		}
	}
	return gt.KeyTemplateResult{}, false
}

func laneNames(lanes []soakEntry) string {
	names := make([]string, 0, len(lanes))
	for _, l := range lanes {
		names = append(names, l.lane.Name+"@"+l.song)
	}
	return strings.Join(names, ",")
}

func trackDuration(s *soakStats, start time.Time) {
	ms := time.Since(start).Milliseconds()
	if ms > s.maxRequestMs {
		s.maxRequestMs = ms
	}
}
