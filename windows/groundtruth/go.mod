module native-lite/windows/groundtruth

go 1.22

require (
	github.com/AMDL-Web/amcore-go v0.0.0
	github.com/Eyevinn/mp4ff v0.62.0
)

// The amcore-go checkout is a read-only external input, exactly as in
// macos/groundtruth.  Point this at your local checkout before building:
//
//	go mod edit -replace github.com/AMDL-Web/amcore-go=/path/to/amcore-go
replace github.com/AMDL-Web/amcore-go => /path/to/amcore-go
