package xrayschema

import "errors"

var ErrUnknownRelease = errors.New("xrayschema: no allow-list for this Xray release")

func releases() []Table {
	return []Table{
		{tag: "v26.11.9", build: outbound, rules: statefulRules},
	}
}

func For(tag string) (Table, error) {
	for _, t := range releases() {
		if t.tag == tag {
			return t, nil
		}
	}
	return Table{}, ErrUnknownRelease
}

func Newest() Table {
	rs := releases()
	return rs[len(rs)-1]
}

func Releases() []string {
	rs := releases()
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = r.tag
	}
	return out
}
