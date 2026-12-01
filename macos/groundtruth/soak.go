package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	gt "native-lite/common/groundtruth"
)

type soakLane struct {
	lane     gt.Lane
	samples  [][]byte
	baseline [][]byte
	oracle   []byte
}

type soakStats struct {
	iterations int
	samples    int
	mismatches int
	errors     int
	keyCalls   int
	m3u8Calls  int
	webCalls   int
	maxReqMS   int
}

// runSoak keeps the backend under a light, realistic load: it cycles the
// prepared key lanes, requests /key templates, decrypts samples locally via
// amcore-go/fairplay, and verifies every sample is codec-plausible and
// byte-equal to the lane baseline (and x86 oracle when available).
func runSoak(client *http.Client, base, workDir string, songs []string, oracleDir string,
	seconds, sleepMS, batch, pid, segment int) error {
	_ = workDir
	var lanes []soakLane
	for _, song := range songs {
		master, err := getM3U8(client, base, song)
		if err != nil {
			return fmt.Errorf("m3u8 failed for %s: %w", song, err)
		}
		deviceLanes, err := gt.DeviceLanes(client, master, song, segment)
		if err != nil {
			return fmt.Errorf("lane discovery failed for %s: %w", song, err)
		}
		for _, lane := range deviceLanes {
			if lane.Segment.Index != 0 && lane.Segment.Index != segment {
				continue
			}
			samples, err := gt.ExtractSamples(client, lane, batch)
			if err != nil || len(samples) == 0 {
				// A missing variant is not fatal for the soak; keep the rest.
				continue
			}
			usable := samples[:0]
			for _, ct := range samples {
				if len(ct) >= 16 {
					usable = append(usable, ct)
				}
			}
			if len(usable) == 0 {
				continue
			}
			keyRes, err := gt.FetchKeyTemplate(client, base, lane.Adam, lane.KeyURI, "")
			if err != nil {
				return fmt.Errorf("initial /key failed for %s: %w", lane.Name, err)
			}
			baseline := make([][]byte, 0, len(usable))
			for _, ct := range usable {
				plain, aligned, err := gt.DecryptWithTemplate(keyRes.Template, ct)
				if err != nil {
					return fmt.Errorf("initial decrypt failed for %s: %w", lane.Name, err)
				}
				baseline = append(baseline, bytes.Clone(plain[:aligned]))
			}
			entry := soakLane{lane: lane, samples: usable, baseline: baseline}
			if oracleDir != "" {
				if raw, readErr := readOracle(oracleDir, lane); readErr == nil {
					entry.oracle = raw
				}
			}
			lanes = append(lanes, entry)
		}
	}
	if len(lanes) == 0 {
		return fmt.Errorf("no decryptable lanes prepared")
	}
	names := make([]string, 0, len(lanes))
	for _, entry := range lanes {
		names = append(names, entry.lane.Name)
	}
	prepared, _ := json.Marshal(map[string]any{"soak": "prepared", "lanes": len(lanes), "laneNames": strings.Join(names, ",")})
	fmt.Println(string(prepared))

	stats := soakStats{}
	startRSS, _ := processRSSKb(pid)
	peakRSS := startRSS
	startCPU, _ := processCPUSeconds(pid)
	start := time.Now()
	deadline := start.Add(time.Duration(seconds) * time.Second)
	round := 0

	for time.Now().Before(deadline) {
		round++
		for i := range lanes {
			entry := &lanes[i]
			reqStart := time.Now()
			keyRes, err := gt.FetchKeyTemplate(client, base, entry.lane.Adam, entry.lane.KeyURI, "")
			took := time.Since(reqStart)
			if took.Milliseconds() > int64(stats.maxReqMS) {
				stats.maxReqMS = int(took.Milliseconds())
			}
			if err != nil {
				stats.errors++
				fmt.Printf("{\"soak\":\"error\",\"op\":\"key\",\"lane\":%q,\"error\":%q}\n", entry.lane.Name, err.Error())
				continue
			}
			stats.keyCalls++

			for sIdx, ct := range entry.samples {
				plain, aligned, err := gt.DecryptWithTemplate(keyRes.Template, ct)
				if err != nil {
					stats.errors++
					fmt.Printf("{\"soak\":\"error\",\"op\":\"decrypt\",\"lane\":%q,\"sample\":%d,\"error\":%q}\n",
						entry.lane.Name, sIdx, err.Error())
					continue
				}
				got := plain[:aligned]
				stats.samples++
				if !gt.Plausible(entry.lane.Codec, plain) {
					stats.mismatches++
					fmt.Printf("{\"soak\":\"implausible\",\"lane\":%q,\"round\":%d,\"sample\":%d,\"sha\":%q}\n",
						entry.lane.Name, round, sIdx, gt.Hash(got))
				}
				if sIdx < len(entry.baseline) && !bytes.Equal(got, entry.baseline[sIdx]) {
					stats.mismatches++
					fmt.Printf("{\"soak\":\"baselineMismatch\",\"lane\":%q,\"round\":%d,\"sample\":%d,\"sha\":%q,\"wantSha\":%q}\n",
						entry.lane.Name, round, sIdx, gt.Hash(got), gt.Hash(entry.baseline[sIdx]))
				}
				if sIdx == 0 && entry.oracle != nil && !bytes.Equal(got, entry.oracle) {
					stats.mismatches++
					fmt.Printf("{\"soak\":\"oracleMismatch\",\"lane\":%q,\"round\":%d,\"sha\":%q,\"oracleSha\":%q}\n",
						entry.lane.Name, round, gt.Hash(got), gt.Hash(entry.oracle))
				}
			}
		}
		stats.iterations++

		// Expensive guest paths at a much lower rate: one playlist lease call
		// every 8 rounds, one status + token check every 16.
		if round%8 == 0 {
			song := songs[round/8%len(songs)]
			reqStart := time.Now()
			if _, err := getM3U8(client, base, song); err != nil {
				stats.errors++
				fmt.Printf("{\"soak\":\"m3u8Error\",\"round\":%d,\"error\":%q}\n", round, err.Error())
			} else {
				stats.m3u8Calls++
			}
			if took := time.Since(reqStart); took.Milliseconds() > int64(stats.maxReqMS) {
				stats.maxReqMS = int(took.Milliseconds())
			}
		}
		if round%16 == 0 {
			if _, err := checkStatus(client, base); err != nil {
				stats.errors++
				fmt.Printf("{\"soak\":\"statusError\",\"round\":%d,\"error\":%q}\n", round, err.Error())
			} else {
				stats.webCalls++
			}
			if tok, err := checkToken(client, base); err != nil || tok.MusicTokenLen == 0 {
				stats.errors++
				errMsg := "empty music token"
				if err != nil {
					errMsg = err.Error()
				}
				fmt.Printf("{\"soak\":\"tokenError\",\"round\":%d,\"error\":%q}\n", round, errMsg)
			}
			if rss, err := processRSSKb(pid); err == nil {
				if rss > peakRSS {
					peakRSS = rss
				}
			}
		}
		time.Sleep(time.Duration(sleepMS) * time.Millisecond)
	}

	endRSS, _ := processRSSKb(pid)
	if endRSS > peakRSS {
		peakRSS = endRSS
	}
	endCPU, _ := processCPUSeconds(pid)
	summary := map[string]any{
		"soak":         "summary",
		"iterations":   stats.iterations,
		"lanes":        len(lanes),
		"samples":      stats.samples,
		"mismatches":   stats.mismatches,
		"errors":       stats.errors,
		"keyCalls":     stats.keyCalls,
		"m3u8Calls":    stats.m3u8Calls,
		"statusCalls":  stats.webCalls,
		"wallSeconds":  int(time.Since(start).Seconds()),
		"maxRequestMs": stats.maxReqMS,
		"rssStartKb":   startRSS,
		"rssEndKb":     endRSS,
		"rssPeakKb":    peakRSS,
		"cpuSeconds":   endCPU - startCPU,
	}
	raw, _ := json.Marshal(summary)
	fmt.Println(string(raw))
	if stats.errors > 0 || stats.mismatches > 0 {
		return fmt.Errorf("%d errors, %d mismatches", stats.errors, stats.mismatches)
	}
	return nil
}

func readOracle(dir string, lane gt.Lane) ([]byte, error) {
	return os.ReadFile(dir + "/" + OracleFile(lane))
}

func processRSSKb(pid int) (int, error) {
	if pid <= 0 {
		return 0, fmt.Errorf("no pid")
	}
	out, err := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(out))
	if len(fields) == 0 {
		return 0, fmt.Errorf("process exited")
	}
	return strconv.Atoi(fields[0])
}

func processCPUSeconds(pid int) (float64, error) {
	if pid <= 0 {
		return 0, fmt.Errorf("no pid")
	}
	out, err := exec.Command("ps", "-o", "time=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return 0, err
	}
	return parseCPUTime(strings.TrimSpace(string(out)))
}

func parseCPUTime(value string) (float64, error) {
	parts := strings.Split(value, ":")
	if len(parts) < 2 {
		return 0, fmt.Errorf("bad time %q", value)
	}
	seconds, err := strconv.ParseFloat(parts[len(parts)-1], 64)
	if err != nil {
		return 0, err
	}
	minutes, err := strconv.ParseFloat(parts[len(parts)-2], 64)
	if err != nil {
		return 0, err
	}
	total := minutes*60 + seconds
	if len(parts) == 3 {
		hours, err := strconv.ParseFloat(parts[0], 64)
		if err != nil {
			return 0, err
		}
		total += hours * 3600
	}
	return total, nil
}
