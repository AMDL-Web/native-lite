module native-lite/linux/groundtruth

go 1.26.0

require (
	github.com/AMDL-Web/amcore-go v0.0.0
	github.com/Eyevinn/mp4ff v0.62.0
)

// The amcore-go checkout is a read-only external input, exactly as in
// macos/ and windows/groundtruth.  Point this at your local checkout before
// building (`go mod edit -replace github.com/AMDL-Web/amcore-go=$HOME/Developer/amcore-go`);
// the committed value stays a placeholder so no machine path leaks in.
//
//	go mod edit -replace github.com/AMDL-Web/amcore-go=/path/to/amcore-go
replace github.com/AMDL-Web/amcore-go => /path/to/amcore-go
