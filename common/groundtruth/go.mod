module native-lite/common/groundtruth

go 1.26.0

require (
	github.com/AMDL-Web/amcore-go v0.0.0
	github.com/Eyevinn/mp4ff v0.62.0
)

// Point this at your local amcore-go checkout before building:
//
//	go mod edit -replace github.com/AMDL-Web/amcore-go=/path/to/amcore-go
replace github.com/AMDL-Web/amcore-go => /Users/liangyangjunwei/Developer/amcore-go
