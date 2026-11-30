module native-lite/windows/groundtruth

go 1.26.0

require (
	github.com/AMDL-Web/amcore-go v0.0.0
	github.com/Eyevinn/mp4ff v0.62.0 // indirect
)

require native-lite/common/groundtruth v0.0.0

// The envelope/HLS/sample/license plumbing is shared with macos/groundtruth.
replace native-lite/common/groundtruth => ../../common/groundtruth

// amcore-go is a read-only external checkout, as in the other platform
// harnesses.  Point this at your local copy before building:
//
//	go mod edit -replace github.com/AMDL-Web/amcore-go=/path/to/amcore-go
replace github.com/AMDL-Web/amcore-go => /path/to/amcore-go
