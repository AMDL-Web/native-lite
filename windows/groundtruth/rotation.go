// rotation.go — does a playback-lease rotation change what /decrypt-sample
// returns for the same ciphertext?
//
// A rotation invalidates every FairPlay key context, and the runtime reports it
// by throwing (the abort recovery point in guard.cpp) or by rebuilding contexts
// behind the caller's back.  The soak verifies each decrypted sample against
// pure-Go Temari *using the template /key returned in the same round*, so a
// rotation that lands between /key and /decrypt-sample turns that pairing into a
// mismatch that says nothing about the runtime: the template and the context
// would simply belong to different licenses.
//
// This check separates the two questions:
//
//	1. is the ciphertext → plaintext mapping stable across a rotation?
//	   (decrypt the same samples twice, with the rotation in between)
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
	"net/url"
	"time"

	"github.com/AMDL-Web/amcore-go/fairplay"
)

type rotationCheck struct {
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

func runRotationCheck(base, work, adam string, waitSeconds, limit int) error {
	client := &http.Client{Timeout: 45 * time.Second}

	master := getM3U8(client, base, adam)
	if master == "" {
		return fmt.Errorf("m3u8 unavailable")
	}
	lanes := deviceKeyLanes(client, master, 1)
	if len(lanes) == 0 {
		return fmt.Errorf("no key lanes in the master playlist")
	}
	pick := lanes[len(lanes)-1] // the track lane; the prefetch lane comes first
	for _, l := range lanes {
		if l.name == "track" {
			pick = l
		}
	}

	samples, err := extractSamples(client, pick, limit)
	if err != nil {
		return fmt.Errorf("sample extraction failed: %w", err)
	}
	if len(samples) == 0 {
		return fmt.Errorf("no encrypted samples")
	}

	decryptAll := func() ([][]byte, error) {
		out := make([][]byte, 0, len(samples))
		for _, ct := range samples {
			got, err := decryptSample(client, base, pick.adam, pick.keyURI, ct)
			if err != nil {
				return nil, err
			}
			out = append(out, got)
		}
		return out, nil
	}

	res := rotationCheck{Lane: pick.name, WaitSeconds: waitSeconds, Samples: len(samples)}
	before, err := decryptAll()
	if err != nil {
		res.NativeBeforeError = err.Error()
		fmt.Println(marshal(res))
		return err
	}
	res.BeforeSha = hash(bytes.Join(before, nil))

	// The rotation happens on the server's own schedule (NATIVE_ROTATE_LEASE_MS);
	// this is the window that has to contain one.
	time.Sleep(time.Duration(waitSeconds) * time.Second)

	after, err := decryptAll()
	if err != nil {
		res.NativeAfterError = err.Error()
		fmt.Println(marshal(res))
		return err
	}
	res.AfterSha = hash(bytes.Join(after, nil))
	res.SameAcrossRotate = bytes.Equal(bytes.Join(before, nil), bytes.Join(after, nil))

	// Template captured *after* the rotation: this is the pairing the soak relies
	// on, and the only one that can be compared byte-for-byte.
	keyURL := base + "/key?" + url.Values{"adamId": {pick.adam}, "uri": {pick.keyURI}}.Encode()
	env, err := envelopeGet(client, keyURL)
	if err != nil {
		return fmt.Errorf("key request failed: %w", err)
	}
	if env.Code != 0 {
		return fmt.Errorf("key code %d", env.Code)
	}
	tmpl, err := fairplay.ParseTemplate(env.Data)
	if err != nil {
		return fmt.Errorf("template parse failed: %w", err)
	}

	matches := 0
	temariParts := make([][]byte, 0, len(samples))
	for i, ct := range samples {
		want := bytes.Clone(ct)
		tmpl.DecryptSample(want)
		aligned := len(ct) &^ 15
		temariParts = append(temariParts, want[:aligned])
		if plausible(pick.codec, want[:aligned]) {
			res.PlausibleTemari++
		}
		if plausible(pick.codec, after[i]) {
			res.PlausibleNative++
		}
		if bytes.Equal(after[i], want[:aligned]) {
			matches++
		}
	}
	res.TemariSha = hash(bytes.Join(temariParts, nil))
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
