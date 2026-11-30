module native-lite/macos/groundtruth

go 1.26.0

require native-lite/common/groundtruth v0.0.0

require (
	github.com/AMDL-Web/amcore-go v0.0.0 // indirect
	github.com/Eyevinn/mp4ff v0.62.0 // indirect
)

// amcore-go is a read-only external checkout, as in the other platform
// harnesses.  Point this at your local copy before building.
replace github.com/AMDL-Web/amcore-go => /Users/liangyangjunwei/Developer/amcore-go

replace native-lite/common/groundtruth => ../../common/groundtruth
