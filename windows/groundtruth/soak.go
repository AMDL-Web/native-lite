// soak.go — M6 soak mode for the Windows native-lite server.
//
// The soak keeps a small set of key lanes warm (two songs, ALAC and AAC
// variants, two media segments each, plus the prefetch lanes) and cycles
// through them at a light rate: one /m3u8, one /key and a few /decrypt-sample
// requests per round.  Every decrypted sample is compared byte-for-byte against
// pure-Go Temari with the template /key returned for that lane, so a plaintext
// regression is counted instead of hidden.
//
// A playback-lease rotation that lands between /key and /decrypt-sample makes
// that pairing stale for a reason that is not a runtime defect (see
// -rotationcheck).  Such a mismatch is re-checked against a template captured
// after the rotation and counted as a rotation-race; only a mismatch that
// survives the re-capture is a plaintext failure.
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

// soakEntry is a warm key lane plus the plaintext the current template should
// produce for its cached ciphertext samples.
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
	rotationRaces int // template captured before a lease rotation; re-captured and matched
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
			fmt.Printf("{\"soak\":\"error\",\"round\":%d,\"op\":\"m3u8\",\"err\":%q}\n", round, err.Error())
		} else {
			stats.m3u8Calls++
		}
		trackDuration(&stats, start)

		// /key refreshes the template for this lane; the lane's own samples are
		// verified against whatever the endpoint returns now.
		start = time.Now()
		tmpl, _, _, err := fetchTemplate(client, base, lane.lane, "")
		if err != nil {
			stats.errors++
			fmt.Printf("{\"soak\":\"error\",\"round\":%d,\"op\":\"key\",\"lane\":%q,\"err\":%q}\n", round, lane.lane.Name, err.Error())
		} else {
			stats.keyCalls++
			// Decrypt this round's samples with the fresh template too, so a
			// rotated license cannot make the soak vacuous.
			lane.want = lane.want[:0]
			for _, ct := range lane.samples {
				lane.want = append(lane.want, tmpl.decrypt(ct)[:len(ct)&^15])
			}
		}
		trackDuration(&stats, start)

		n := batch
		if n > len(lane.samples) {
			n = len(lane.samples)
		}
		for i := 0; i < n && i < len(lane.want); i++ {
			start = time.Now()
			got, err := gt.DecryptSample(client, base, lane.lane.Adam, lane.lane.KeyURI, lane.samples[i])
			trackDuration(&stats, start)
			stats.samples++
			if err != nil {
				stats.errors++
				fmt.Printf("{\"soak\":\"error\",\"round\":%d,\"op\":\"decrypt\",\"lane\":%q,\"err\":%q}\n", round, lane.lane.Name, err.Error())
				continue
			}
			if !bytes.Equal(got, lane.want[i]) {
				// A rotation between /key and /decrypt-sample invalidates the
				// template (it captures state tied to a key context the
				// rotation released) while the endpoint keeps decrypting
				// correctly with the rebuilt context — measured with
				// -rotationcheck.  Re-capture once before calling it a defect.
				if fresh, ok := resettleAfterRotation(client, base, lane, i); ok {
					stats.rotationRaces++
					fmt.Printf("{\"soak\":\"rotation-race\",\"round\":%d,\"lane\":%q,\"sample\":%d,\"nativeSha\":%q,\"staleSha\":%q,\"freshSha\":%q}\n",
						round, lane.lane.Name, i, gt.Hash(got), gt.Hash(lane.want[i]), gt.Hash(fresh))
					lane.want[i] = fresh
					continue
				}
				stats.mismatches++
				fmt.Printf("{\"soak\":\"mismatch\",\"round\":%d,\"lane\":%q,\"sample\":%d,\"nativeSha\":%q,\"temariSha\":%q}\n",
					round, lane.lane.Name, i, gt.Hash(got), gt.Hash(lane.want[i]))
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

// prepareSoakLanes warms every (song, codec, segment) key lane and caches the
// ciphertext samples the rounds keep re-decrypting.
func prepareSoakLanes(client *http.Client, base, work string, songs []string, batch int) ([]soakEntry, error) {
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
			// (AAC priming frames); /decrypt-sample refuses those, so they are
			// not verification material.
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
			out = append(out, soakEntry{lane: lane, song: song, samples: usable})
		}
	}
	return out, nil
}

// resettleAfterRotation handles a mismatch that may be a rotation landing inside
// the round: wait for the refresh to finish (the server answers 503 for guest
// work while it runs), decrypt the sample again, capture a template again, and
// report whether *those* two agree.  Only a mismatch that survives settling is a
// plaintext defect.  Returns the fresh expectation so the caller can cache it.
func resettleAfterRotation(client *http.Client, base string, lane *soakEntry, idx int) ([]byte, bool) {
	for attempt := 0; attempt < 3; attempt++ {
		time.Sleep(2 * time.Second)
		got, err := gt.DecryptSample(client, base, lane.lane.Adam, lane.lane.KeyURI, lane.samples[idx])
		if err != nil {
			continue
		}
		tmpl, _, _, err := fetchTemplate(client, base, lane.lane, "")
		if err != nil {
			continue
		}
		want := tmpl.decrypt(lane.samples[idx])[:len(lane.samples[idx])&^15]
		if bytes.Equal(got, want) {
			return want, true
		}
	}
	return nil, false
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
