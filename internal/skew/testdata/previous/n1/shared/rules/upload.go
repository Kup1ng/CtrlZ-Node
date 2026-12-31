package rules

import "sort"

type UploadMode uint8

const (
	UploadNewOnly UploadMode = 1

	UploadUpsert UploadMode = 2
)

type Item struct {
	Key     string
	Folder  string
	Payload string
}

type UploadResult struct {
	Created   int
	Updated   int
	Skipped   int
	Conflicts int
	Merged    []Item
}

func MergeUpload(existing, incoming []Item, mode UploadMode) UploadResult {
	state := make(map[string]Item, len(existing)+len(incoming))
	for _, it := range existing {
		state[it.Key] = it
	}
	var res UploadResult
	for _, in := range incoming {
		cur, ok := state[in.Key]
		switch {
		case !ok:
			state[in.Key] = in
			res.Created++
		case cur.Folder != in.Folder:
			res.Conflicts++
		case mode == UploadUpsert && cur.Payload != in.Payload:
			state[in.Key] = in
			res.Updated++
		default:
			res.Skipped++
		}
	}
	res.Merged = make([]Item, 0, len(state))
	for _, it := range state {
		res.Merged = append(res.Merged, it)
	}
	sort.Slice(res.Merged, func(i, j int) bool { return res.Merged[i].Key < res.Merged[j].Key })
	return res
}
