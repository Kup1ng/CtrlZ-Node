package reason

import (
	"errors"
	"fmt"
)

type Code string

const (
	BadMagic           Code = "bad_magic"
	UnsupportedMajor   Code = "unsupported_major"
	LengthMismatch     Code = "length_mismatch"
	BadDirectory       Code = "bad_directory"
	MissingSection     Code = "missing_section"
	BadSection         Code = "bad_section"
	IndexRange         Code = "index_range"
	Unsorted           Code = "unsorted"
	BadEnum            Code = "bad_enum"
	BadName            Code = "bad_name"
	HashMismatch       Code = "hash_mismatch"
	SizeCap            Code = "size_cap"
	Panic              Code = "panic"
	UnsupportedSection Code = "unsupported_section"
)

func All() []Code {
	return []Code{BadMagic, UnsupportedMajor, LengthMismatch, BadDirectory, MissingSection, BadSection,
		IndexRange, Unsorted, BadEnum, BadName, HashMismatch, SizeCap, Panic, UnsupportedSection}
}

type Error struct {
	Code    Code
	Section string
	Offset  uint64
	Detail  string
}

func (e *Error) Error() string {
	s := string(e.Code)
	if e.Section != "" {
		s += " in " + e.Section
	}
	if e.Offset != 0 {
		s += fmt.Sprintf(" at %d", e.Offset)
	}
	if e.Detail != "" {
		s += ": " + e.Detail
	}
	return s
}

func New(c Code, section string, off uint64, format string, args ...any) *Error {
	return &Error{Code: c, Section: section, Offset: off, Detail: fmt.Sprintf(format, args...)}
}

func CodeOf(err error) Code {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}
