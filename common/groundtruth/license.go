package groundtruth

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/AMDL-Web/amcore-go/hls"
	"github.com/AMDL-Web/amcore-go/widevine"
)

// LicenseResult is the shared /license verification record.
type LicenseResult struct {
	Check        string `json:"check"`
	Pass         bool   `json:"ok"`
	LicenseBytes int    `json:"licenseBytes"`
	Renew        int    `json:"renew"`
	KeyCount     int    `json:"keyCount"`
	ContentKeys  int    `json:"contentKeys"`
	KidMatches   bool   `json:"kidMatches"`
	Error        string `json:"error,omitempty"`
}

// CheckWebPlayback fetches /webplayback and stores the (private) signed URL for
// the license check.
func CheckWebPlayback(client *http.Client, base, adam, workDir string) (int, error) {
	env, err := EnvelopeGet(client, base+"/webplayback?adamId="+adam)
	if err != nil {
		return 0, err
	}
	var data struct {
		M3U8 string `json:"m3u8"`
	}
	if err := json.Unmarshal(env.Data, &data); err != nil {
		return 0, err
	}
	if data.M3U8 == "" {
		return 0, ErrNotAvailable
	}
	if err := WritePrivate(workDir+"/webplayback.url", []byte(data.M3U8+"\n")); err != nil {
		return 0, err
	}
	return len(data.M3U8), nil
}

// CheckLicense runs a real Widevine L3 exchange against /license and verifies
// the returned license with the same session object.
func CheckLicense(client *http.Client, base, adam, workDir string) (LicenseResult, error) {
	res := LicenseResult{Check: "license"}
	rawURL, err := readPrivate(workDir + "/webplayback.url")
	if err != nil {
		return res, errors.New("webplayback url missing")
	}
	master, err := Fetch(client, rawURL)
	if err != nil {
		return res, err
	}
	webBase := rawURL
	if bytes.Contains(master, []byte("#EXT-X-STREAM-INF")) {
		mediaURI := ""
		for _, v := range ParseMaster(master, webBase) {
			if strings.Contains(v.Attrs["CODECS"], "mp4a.40.2") {
				mediaURI = v.URI
				break
			}
		}
		if mediaURI == "" {
			return res, errors.New("no aac-lc variant in web playback")
		}
		webBase = mediaURI
		if master, err = Fetch(client, mediaURI); err != nil {
			return res, err
		}
	}
	wv, err := hls.ParseAACLCMedia(string(master), webBase)
	if err != nil {
		return res, err
	}
	kid, err := base64.StdEncoding.DecodeString(wv.KID)
	if err != nil {
		if kid, err = base64.RawURLEncoding.DecodeString(wv.KID); err != nil {
			return res, errors.New("playlist KID is not base64")
		}
	}
	session, err := widevine.NewSession(kid)
	if err != nil {
		return res, err
	}
	payload := map[string]string{
		"adamId":    adam,
		"challenge": base64.StdEncoding.EncodeToString(session.Challenge),
		"uri":       wv.KeyURI,
		"drm-type":  "wv",
	}
	raw, status, err := PostJSON(client, base+"/license", payload)
	if err != nil {
		return res, err
	}
	if status/100 != 2 {
		return res, fmt.Errorf("license endpoint status %d", status)
	}
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return res, err
	}
	if env.Code != 0 {
		return res, fmt.Errorf("license endpoint code %d", env.Code)
	}
	var data struct {
		License string `json:"license"`
		Renew   int    `json:"renew"`
	}
	if err := json.Unmarshal(env.Data, &data); err != nil {
		return res, err
	}
	license, err := base64.StdEncoding.DecodeString(data.License)
	if err != nil {
		return res, errors.New("license is not base64")
	}
	res.LicenseBytes = len(license)
	res.Renew = data.Renew
	keys, err := session.Keys(license)
	if err != nil {
		return res, fmt.Errorf("license verification failed: %w", err)
	}
	res.KeyCount = len(keys)
	shortKid := kid
	if len(shortKid) > 16 {
		shortKid = shortKid[len(shortKid)-16:]
	}
	for _, k := range keys {
		if k.Type != widevine.KeyTypeContent || len(k.Key) == 0 {
			continue
		}
		res.ContentKeys++
		if bytes.Equal(k.KID, shortKid) {
			res.KidMatches = true
		}
	}
	res.Pass = res.ContentKeys > 0 && res.KidMatches
	if !res.Pass {
		return res, errors.New("license carried no matching content key")
	}
	return res, nil
}
