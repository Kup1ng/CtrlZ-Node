package sock

import (
	"errors"
	"regexp"
)

const (
	OpTest     = "test"
	OpAddOut   = "ado"
	OpAddIn    = "adi"
	OpAddRules = "adrules"
	OpRmOut    = "rmo"
	OpRmIn     = "rmi"
	OpRmRules  = "rmrules"
)

const (
	MaxCtlTags   = 16
	MaxCtlStdin  = 256 << 10
	MaxCtlError  = 4 << 10
	maxTagLength = 64
)

type CtlMsg struct {
	Type string `json:"t"`

	Run    *CtlRun    `json:"run,omitempty"`
	Result *CtlResult `json:"result,omitempty"`
}

const (
	CtlTypeRun    = "run"
	CtlTypeResult = "result"
)

type CtlRun struct {
	ID      uint64   `json:"id"`
	Version string   `json:"version"`
	Op      string   `json:"op"`
	Slot    string   `json:"slot,omitempty"`
	Tags    []string `json:"tags,omitempty"`
	Stdin   []byte   `json:"stdin,omitempty"`
}

type CtlResult struct {
	ID    uint64 `json:"id"`
	Exit  int32  `json:"exit"`
	Error string `json:"error,omitempty"`
}

var CtlCodec = Codec[CtlMsg]{Check: (*CtlMsg).check}

var (
	versionRE = regexp.MustCompile(`^v[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$`)

	inTagRE   = regexp.MustCompile(`^in:[0-9a-f]{32}\.[0-9]{1,9}$`)
	ruleTagRE = regexp.MustCompile(`^L[0-9a-f]{32}\.[0-9]{1,9}$`)
	outTagRE  = regexp.MustCompile(`^L[0-9a-f]{32}\.[0-9]{1,9}\.[0-9]{1,3}$`)
)

func (m *CtlMsg) check() error {
	return one(m.Type,
		field{CtlTypeRun, m.Run != nil, func() error { return m.Run.check() }},
		field{CtlTypeResult, m.Result != nil, func() error { return lenMax("error", len(m.Result.Error), MaxCtlError) }},
	)
}

func (r *CtlRun) check() error {
	if !versionRE.MatchString(r.Version) {
		return errors.New("sock: ctl version is not a release tag")
	}
	hasStdin := false
	var tagRE *regexp.Regexp
	switch r.Op {
	case OpTest, OpAddOut, OpAddIn, OpAddRules:
		hasStdin = true
	case OpRmOut:
		tagRE = outTagRE
	case OpRmIn:
		tagRE = inTagRE
	case OpRmRules:
		tagRE = ruleTagRE
	default:
		return errors.New("sock: unknown ctl operation")
	}
	if r.Op == OpTest {
		if r.Slot != "" {
			return errors.New("sock: test takes no slot")
		}
	} else if r.Slot != "a" && r.Slot != "b" {
		return errors.New("sock: ctl slot is not a or b")
	}
	if len(r.Tags) > MaxCtlTags {
		return errors.New("sock: too many ctl tags")
	}
	if hasStdin {

		if len(r.Tags) != 0 || len(r.Stdin) == 0 {
			return errors.New("sock: this operation takes stdin and no tags")
		}
	} else if len(r.Tags) == 0 || len(r.Stdin) != 0 {
		return errors.New("sock: this operation takes tags and no stdin")
	}
	if len(r.Stdin) > MaxCtlStdin {
		return errors.New("sock: ctl stdin over its cap")
	}
	for _, t := range r.Tags {
		if len(t) > maxTagLength || !tagRE.MatchString(t) {
			return errors.New("sock: a ctl tag is not in the form of its operation")
		}
	}
	return nil
}
