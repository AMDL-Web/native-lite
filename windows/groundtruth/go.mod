module native-lite/windows/groundtruth

go 1.26.0

require (
	github.com/AMDL-Web/amcore-go v0.2.1 // indirect
	github.com/Eyevinn/mp4ff v0.62.0 // indirect
)

require native-lite/common/groundtruth v0.0.0

// The envelope/HLS/sample/license plumbing is shared with macos/groundtruth.
replace native-lite/common/groundtruth => ../../common/groundtruth
