// rotation.go — does a playback-lease rotation change what /decrypt-sample
// returns for the same ciphertext?
//
// A rotation invalidates every FairPlay key context.  The soak verifies each
// decrypted sample against pure-Go Temari *using the template /key returned in
// the same round*, so a rotation that lands between /key and /decrypt-sample
// turns that pairing into a mismatch that says nothing about the runtime: the
// template would simply belong to a licence that no longer exists.
//
// This check separates the two questions:
//
//	1. is the ciphertext → plaintext mapping stable across a rotation?
//	   (decrypt the same samples twice, with the rotation window in between)
//	2. does the *current* native decrypt agree with Temari given a template
//	   captured after the rotation?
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
	Lane              string `json:"lane"`
	WaitSeconds       int    `json:"waitSeconds"`
	Samples           int    `json:"samples"`
	SameAcrossRotate  bool   `json:"sameAcrossRotation"`
	MatchesTemari     bool   `json:"matchesTemariAfterRotation"`
	PlausibleNative   int    `json:"plausibleNative"`
	PlausibleTemari   int    `json:"plausibleTemari"`
	BeforeSha         string `json:"beforeSha"`
	AfterSha          string `json:"afterSha"`
	TemariSha         string `json:"temariSha"`
	NativeBeforeError string `json:"nativeBeforeError,omitempty"`
	NativeAfterError  string `json:"nativeAfterError,omitempty"`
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

	samples, err := gt.ExtractSamples(client, pick, limit)
	if err != nil {
		return fmt.Errorf("sample extraction failed: %w", err)
	}
	if len(samples) == 0 {
		return fmt.Errorf("no encrypted samples")
	}

	decryptAll := func() ([][]byte, error) {
		out := make([][]byte, 0, len(samples))
		for _, ct := range samples {
			got, err := gt.DecryptSample(client, base, pick.Adam, pick.KeyURI, ct)
			if err != nil {
				return nil, err
			}
			out = append(out, got)
		}
		return out, nil
	}

	res := rotationResult{Lane: pick.Name, WaitSeconds: waitSeconds, Samples: len(samples)}
	before, err := decryptAll()
	if err != nil {
		res.NativeBeforeError = err.Error()
		fmt.Println(marshal(res))
		return err
	}
	res.BeforeSha = gt.Hash(bytes.Join(before, nil))

	// The rotation happens on the server's own schedule (NATIVE_ROTATE_LEASE_MS);
	// this is the window that has to contain one.
	time.Sleep(time.Duration(waitSeconds) * time.Second)

	after, err := decryptAll()
	if err != nil {
		res.NativeAfterError = err.Error()
		fmt.Println(marshal(res))
		return err
	}
	res.AfterSha = gt.Hash(bytes.Join(after, nil))
	res.SameAcrossRotate = bytes.Equal(bytes.Join(before, nil), bytes.Join(after, nil))

	// Template captured *after* the rotation: this is the pairing the soak
	// relies on, and the only one that can be compared byte-for-byte.
	tmpl, _, _, err := fetchTemplate(client, base, pick, "")
	if err != nil {
		return err
	}

	matches := 0
	temariParts := make([][]byte, 0, len(samples))
	for i, ct := range samples {
		want := tmpl.decrypt(ct)
		aligned := len(ct) &^ 15
		temariParts = append(temariParts, want[:aligned])
		if gt.Plausible(pick.Codec, want[:aligned]) {
			res.PlausibleTemari++
		}
		if gt.Plausible(pick.Codec, after[i]) {
			res.PlausibleNative++
		}
		if bytes.Equal(after[i], want[:aligned]) {
			matches++
		}
	}
	res.TemariSha = gt.Hash(bytes.Join(temariParts, nil))
	res.MatchesTemari = matches == len(samples)

	fmt.Println(marshal(res))
	if !res.SameAcrossRotate || !res.MatchesTemari {
		return fmt.Errorf("rotation changed the decrypt result")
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
