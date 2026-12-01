// rotation.go — verifies that a playback-lease rotation preserves /key +
// amcore-go/fairplay plaintext byte-for-byte.
//
// A playback-lease rotation invalidates every FairPlay key context and bumps
// /status keyEpoch.  This check captures a /key template before the rotation
// window, decrypts the track samples locally via amcore-go/fairplay, sleeps
// across the rotation window (driven by NATIVE_ROTATE_LEASE_MS), captures a
// fresh /key template after the rotation, decrypts the same ciphertext again,
// and asserts that both plaintexts are codec-plausible and byte-for-byte
// identical.
//
// It prints hashes and booleans only; ciphertext and plaintext stay in memory.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	gt "native-lite/common/groundtruth"
)

type rotationResult struct {
	Lane             string `json:"lane"`
	WaitSeconds      int    `json:"waitSeconds"`
	Samples          int    `json:"samples"`
	EpochBefore      int64  `json:"epochBefore"`
	EpochAfter       int64  `json:"epochAfter"`
	Rotated          bool   `json:"rotated"`
	SameAcrossRotate bool   `json:"sameAcrossRotation"`
	PlausibleBefore  int    `json:"plausibleBefore"`
	PlausibleAfter   int    `json:"plausibleAfter"`
	BeforeSha        string `json:"beforeSha"`
	AfterSha         string `json:"afterSha"`
	BeforeError      string `json:"beforeError,omitempty"`
	AfterError       string `json:"afterError,omitempty"`
}

func runRotationCheck(client *http.Client, base, adam string, limit, waitSeconds int) error {
	master := getM3U8(client, base, adam)
	if master == "" {
		return fmt.Errorf("m3u8 unavailable")
	}
	lanes, err := gt.DeviceLanes(client, master, adam, 1)
	if err != nil {
		return fmt.Errorf("lane discovery failed: %w", err)
	}
	if len(lanes) == 0 {
		return fmt.Errorf("no key lanes in the master playlist")
	}
	pick := lanes[0]
	for _, l := range lanes {
		if strings.HasSuffix(l.Name, "-track") {
			pick = l
			break
		}
	}

	rawSamples, err := gt.ExtractSamples(client, pick, limit)
	if err != nil {
		return fmt.Errorf("sample extraction failed: %w", err)
	}
	samples := rawSamples[:0]
	for _, ct := range rawSamples {
		if len(ct) >= 16 {
			samples = append(samples, ct)
		}
	}
	if len(samples) == 0 {
		return fmt.Errorf("no encrypted samples of at least one cipher block")
	}

	decryptWithFreshKey := func() ([][]byte, int, error) {
		keyRes, err := gt.FetchKeyTemplate(client, base, pick.Adam, pick.KeyURI, "")
		if err != nil {
			if settled, ok := retryKeyAfterRotation(client, base, pick); ok {
				keyRes = settled
			} else {
				return nil, 0, err
			}
		}
		out := make([][]byte, 0, len(samples))
		plausible := 0
		for _, ct := range samples {
			plain, aligned, decErr := gt.DecryptWithTemplate(keyRes.Template, ct)
			if decErr != nil {
				return nil, 0, decErr
			}
			if gt.Plausible(pick.Codec, plain) {
				plausible++
			}
			out = append(out, bytes.Clone(plain[:aligned]))
		}
		return out, plausible, nil
	}

	res := rotationResult{
		Lane:        pick.Name,
		WaitSeconds: waitSeconds,
		Samples:     len(samples),
		EpochBefore: checkStatus(client, base).keyEpoch,
	}

	before, plausibleBefore, err := decryptWithFreshKey()
	if err != nil {
		res.BeforeError = err.Error()
		fmt.Println(marshal(res))
		return err
	}
	res.PlausibleBefore = plausibleBefore
	res.BeforeSha = gt.Hash(bytes.Join(before, nil))

	// The rotation happens on the server's own schedule (NATIVE_ROTATE_LEASE_MS);
	// this is the window that has to contain one.
	time.Sleep(time.Duration(waitSeconds) * time.Second)

	after, plausibleAfter, err := decryptWithFreshKey()
	if err != nil {
		res.AfterError = err.Error()
		res.EpochAfter = checkStatus(client, base).keyEpoch
		res.Rotated = res.EpochAfter > res.EpochBefore
		fmt.Println(marshal(res))
		return err
	}
	res.EpochAfter = checkStatus(client, base).keyEpoch
	res.Rotated = res.EpochAfter > res.EpochBefore
	res.PlausibleAfter = plausibleAfter
	res.AfterSha = gt.Hash(bytes.Join(after, nil))
	res.SameAcrossRotate = bytes.Equal(bytes.Join(before, nil), bytes.Join(after, nil))

	fmt.Println(marshal(res))
	if !res.Rotated {
		return fmt.Errorf("lease did not rotate during %ds wait window (keyEpoch stayed at %d)", waitSeconds, res.EpochAfter)
	}
	if !res.SameAcrossRotate || res.PlausibleBefore != len(samples) || res.PlausibleAfter != len(samples) {
		return fmt.Errorf("rotation changed the /key decrypt result")
	}
	return nil
}

func marshal(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}
