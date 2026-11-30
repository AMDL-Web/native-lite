package groundtruth

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/AMDL-Web/amcore-go/hls"
)

// Variant is one master-playlist variant.
type Variant struct {
	Attrs map[string]string
	URI   string
}

// MediaSegment points at one media segment plus the key URI in force for it.
type MediaSegment struct {
	URI       string
	KeyURI    string
	ByteRange string
	Index     int
}

// Lane is one (song, adamId, key URI, segment) decryption unit.  Song is the
// track's adamId even for the shared prefetch lane, because each song has its
// own segment 0 media.
type Lane struct {
	Name    string
	Song    string
	Adam    string
	KeyURI  string
	Segment MediaSegment
	InitURI string
	InitRng string
	Codec   string
}

// ParseMaster extracts variants from a master playlist.
func ParseMaster(master []byte, base string) []Variant {
	lines := strings.Split(string(master), "\n")
	var out []Variant
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "#EXT-X-STREAM-INF:") || i+1 >= len(lines) {
			continue
		}
		next := strings.TrimSpace(lines[i+1])
		if next == "" || strings.HasPrefix(next, "#") {
			continue
		}
		u, err := url.Parse(next)
		if err != nil {
			continue
		}
		b, _ := url.Parse(base)
		out = append(out, Variant{
			Attrs: hls.ParseAttrs(strings.TrimPrefix(line, "#EXT-X-STREAM-INF:")),
			URI:   b.ResolveReference(u).String(),
		})
	}
	return out
}

// ParseMediaList returns the init segment spec (uri|byterange) and the media
// segments of a media playlist.
func ParseMediaList(media []byte, base string) (string, []MediaSegment, error) {
	lines := strings.Split(string(media), "\n")
	key := ""
	pendingInf := false
	pendingRange := ""
	initStr := ""
	var segs []MediaSegment
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		switch {
		case strings.HasPrefix(line, "#EXT-X-KEY:"):
			key = hls.ParseAttrs(strings.TrimPrefix(line, "#EXT-X-KEY:"))["URI"]
		case strings.HasPrefix(line, "#EXT-X-MAP:"):
			a := hls.ParseAttrs(strings.TrimPrefix(line, "#EXT-X-MAP:"))
			u, err := url.Parse(a["URI"])
			if err != nil {
				return "", nil, err
			}
			b, _ := url.Parse(base)
			initStr = b.ResolveReference(u).String() + "|" + a["BYTERANGE"]
		case strings.HasPrefix(line, "#EXTINF:"):
			pendingInf = true
		case strings.HasPrefix(line, "#EXT-X-BYTERANGE:"):
			pendingRange = strings.TrimSpace(strings.TrimPrefix(line, "#EXT-X-BYTERANGE:"))
		case strings.HasPrefix(line, "#"):
		default:
			if pendingInf && pendingRange != "" {
				u, err := url.Parse(line)
				if err != nil {
					return "", nil, err
				}
				b, _ := url.Parse(base)
				segs = append(segs, MediaSegment{
					URI:       b.ResolveReference(u).String(),
					KeyURI:    key,
					ByteRange: pendingRange,
					Index:     len(segs),
				})
				pendingInf, pendingRange = false, ""
			}
		}
	}
	if initStr == "" || len(segs) == 0 {
		return "", nil, errors.New("media playlist lacks map or byte-range segments")
	}
	return initStr, segs, nil
}

// FetchRange fetches a byte range ("length@start").
func FetchRange(client *http.Client, u, spec string) ([]byte, error) {
	parts := strings.Split(spec, "@")
	if len(parts) != 2 {
		return nil, fmt.Errorf("bad byterange")
	}
	length, err1 := strconv.ParseInt(parts[0], 10, 64)
	start, err2 := strconv.ParseInt(parts[1], 10, 64)
	if err1 != nil || err2 != nil || length <= 0 || start < 0 {
		return nil, fmt.Errorf("bad byterange")
	}
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", start, start+length-1))
	res, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("range GET %s: transport error", Redact(u))
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusPartialContent && res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("range GET %s status %d", Redact(u), res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, length+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) != length {
		return nil, fmt.Errorf("range returned %d bytes", len(b))
	}
	return b, nil
}

// DeviceLanes picks one ALAC and one AAC variant of a device playlist and
// returns prefetch (segment 0) and track (trackSegment) lanes for each.
func DeviceLanes(client *http.Client, master, adam string, trackSegment int) ([]Lane, error) {
	body, err := Fetch(client, master)
	if err != nil {
		return nil, err
	}
	variants := ParseMaster(body, master)
	pick := func(codec string) *Variant {
		for i := range variants {
			if strings.Contains(variants[i].Attrs["CODECS"], codec) {
				return &variants[i]
			}
		}
		return nil
	}
	chosen := []*Variant{}
	if v := pick("alac"); v != nil {
		chosen = append(chosen, v)
	}
	if v := pick("mp4a.40.2"); v != nil {
		chosen = append(chosen, v)
	}
	if len(chosen) == 0 {
		return nil, errors.New("no ALAC/AAC-LC variant in device playlist")
	}
	var lanes []Lane
	for _, variant := range chosen {
		media, err := Fetch(client, variant.URI)
		if err != nil {
			return nil, err
		}
		initSpec, segs, err := ParseMediaList(media, variant.URI)
		if err != nil {
			return nil, err
		}
		parts := strings.SplitN(initSpec, "|", 2)
		codec := "aac"
		if strings.Contains(variant.Attrs["CODECS"], "alac") {
			codec = "alac"
		}
		indices := []int{0}
		if trackSegment > 0 && trackSegment < len(segs) && trackSegment != 0 {
			indices = append(indices, trackSegment)
		}
		for _, idx := range indices {
			if idx >= len(segs) || !strings.HasPrefix(segs[idx].KeyURI, "skd://") {
				continue
			}
			name := codec + "-track"
			laneAdam := adam
			if idx == 0 {
				name = codec + "-prefetch"
				laneAdam = "0"
			}
			lanes = append(lanes, Lane{
				Name: name, Song: adam, Adam: laneAdam, KeyURI: segs[idx].KeyURI,
				Segment: segs[idx], InitURI: parts[0], InitRng: parts[1], Codec: codec,
			})
		}
	}
	return lanes, nil
}
