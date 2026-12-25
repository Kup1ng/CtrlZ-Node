package skew

import (
	"fmt"
	"sort"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
)

// FromPanel are the messages a node takes from a panel: the stream, and what the signed envelopes
// and fetched files on it hold.
func FromPanel() []proto.Message {
	return []proto.Message{&hubv1.HubMessage{}, &policyv1.ConfigEntry{}, &policyv1.PairTable{},
		&signv1.Snapshot{}, &signv1.SignedHead{}, &signv1.Root{}}
}

// Schema lists every field and enum value of the messages reachable from roots, one key for each:
// "message.field" or "enum.VALUE", with the number and the type. A field one release has and the
// other has not is a line that differs.
func Schema(roots []proto.Message) map[string]string {
	out := map[string]string{}
	seen := map[protoreflect.FullName]bool{}
	var message func(protoreflect.MessageDescriptor)
	enum := func(d protoreflect.EnumDescriptor) {
		if seen[d.FullName()] {
			return
		}
		seen[d.FullName()] = true
		for i := range d.Values().Len() {
			v := d.Values().Get(i)
			out[fmt.Sprintf("%s.%s", d.FullName(), v.Name())] = fmt.Sprint(v.Number())
		}
	}
	message = func(d protoreflect.MessageDescriptor) {
		if seen[d.FullName()] {
			return
		}
		seen[d.FullName()] = true
		for i := range d.Fields().Len() {
			f := d.Fields().Get(i)
			t := f.Kind().String()
			switch {
			case f.Message() != nil:
				t = string(f.Message().FullName())
				message(f.Message())
			case f.Enum() != nil:
				t = string(f.Enum().FullName())
				enum(f.Enum())
			}
			oneof := ""
			if o := f.ContainingOneof(); o != nil && !o.IsSynthetic() {
				oneof = " oneof " + string(o.Name())
			}
			out[fmt.Sprintf("%s.%s", d.FullName(), f.Name())] = fmt.Sprintf("%d %s %s%s", f.Number(), f.Cardinality(), t, oneof)
		}
	}
	for _, r := range roots {
		message(r.ProtoReflect().Descriptor())
	}
	return out
}

// Sorted gives the keys of m in order.
func Sorted[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
