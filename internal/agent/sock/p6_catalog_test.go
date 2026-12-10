package sock

import (
	"bytes"
	"strings"
	"sync"
	"testing"
	"time"
)

func goodCatalogMsg() *Msg {
	return &Msg{Type: TypeCatalog, Catalog: &Catalog{Ref: []byte("ref"), Paths: []string{"/var/lib/ctrlz/catalog/aa", "/var/lib/ctrlz/catalog/bb"}}}
}

// catalog and geoip are state slots that come before the image in the snapshot, so a dns that
// restarts holds the set before it judges its first query against the image (11.3, Start).
func TestCatalogAndGeoIPAreStateSlotsBeforeTheImage(t *testing.T) {
	s := startServer(t, ServerConfig{})
	_ = s.Publish(&Msg{Type: TypeImage, Image: &Image{Name: "7"}})
	_ = s.Publish(&Msg{Type: TypeGeoIP, GeoIP: &GeoIP{Country: "/var/lib/ctrlz/bundles/geoip/1/country.mmdb", ASN: "/var/lib/ctrlz/bundles/geoip/1/asn.mmdb"}})
	_ = s.Publish(goodCatalogMsg())
	// A newer message of the slot replaces the older one.
	newer := goodCatalogMsg()
	newer.Catalog.Ref = []byte("ref2")
	_ = s.Publish(newer)
	c := dial(t, s.cfg.Path)
	var types []string
	var ref string
	for i := 0; i < 4; i++ {
		m := readMsg(t, c)
		types = append(types, m.Type)
		if m.Type == TypeCatalog {
			ref = string(m.Catalog.Ref)
		}
	}
	if got := strings.Join(types, ","); got != "hello,catalog,geoip,image" {
		t.Fatalf("snapshot order %s", got)
	}
	if ref != "ref2" {
		t.Fatalf("the snapshot holds %q, not the newest reference", ref)
	}
}

// dns sends catalog_ack and nothing else of the P6 types; a bad code ends its connection.
func TestDNSSendsCatalogAck(t *testing.T) {
	var mu sync.Mutex
	type ack struct {
		v uint64
		e string
	}
	var got []ack
	s := startServer(t, ServerConfig{H: Handlers{CatalogAck: func(v uint64, e string) { mu.Lock(); got = append(got, ack{v, e}); mu.Unlock() }}})
	c := dial(t, s.cfg.Path)
	readMsg(t, c)
	for _, m := range []*Msg{
		{Type: TypeCatalogAck, CatalogAck: &CatalogAck{Version: 7}},
		{Type: TypeCatalogAck, CatalogAck: &CatalogAck{Version: 8, Err: "open"}},
	} {
		if err := Write(c, m, MaxFrameFromDNS); err != nil {
			t.Fatal(err)
		}
	}
	eventually(t, "two acks", func() bool { mu.Lock(); defer mu.Unlock(); return len(got) == 2 })
	if got[0] != (ack{7, ""}) || got[1] != (ack{8, "open"}) {
		t.Fatalf("acks %+v", got)
	}
	// What is the agent's is refused from dns.
	c2 := dial(t, s.cfg.Path)
	readMsg(t, c2)
	_ = Write(c2, goodCatalogMsg(), MaxFrameFromDNS)
	_ = c2.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c2.Read(make([]byte, 8)); err == nil {
		t.Fatal("dns sent a catalog message and stayed connected")
	}
}

func TestP6MessagesAreChecked(t *testing.T) {
	long := "/" + strings.Repeat("a", MaxPathLen)
	bad := []*Msg{
		{Type: TypeCatalog, Catalog: &Catalog{}},
		{Type: TypeCatalog, Catalog: &Catalog{Ref: bytes.Repeat([]byte{1}, MaxCatalogRef+1)}},
		{Type: TypeCatalog, Catalog: &Catalog{Ref: []byte("r"), Paths: []string{"relative/path"}}},
		{Type: TypeCatalog, Catalog: &Catalog{Ref: []byte("r"), Paths: []string{"/var/lib/../etc/passwd"}}},
		{Type: TypeCatalog, Catalog: &Catalog{Ref: []byte("r"), Paths: []string{"/var//lib"}}},
		{Type: TypeCatalog, Catalog: &Catalog{Ref: []byte("r"), Paths: []string{"/var/lib/\x00x"}}},
		{Type: TypeCatalog, Catalog: &Catalog{Ref: []byte("r"), Paths: []string{long}}},
		{Type: TypeCatalog, Catalog: &Catalog{Ref: []byte("r"), Paths: make([]string, MaxCatalogPaths+1)}},
		{Type: TypeCatalogAck, CatalogAck: &CatalogAck{Version: 1, Err: "Not a Code"}},
		{Type: TypeGeoIP, GeoIP: &GeoIP{Country: "/a/country.mmdb"}},
		{Type: TypeGeoIP, GeoIP: &GeoIP{Country: "/a/../country.mmdb", ASN: "/a/asn.mmdb"}},
		// the type names one field and another is set
		{Type: TypeCatalog, GeoIP: &GeoIP{Country: "/a", ASN: "/b"}},
		// a P6 frame carries no field of another generation, and the reverse
		{Type: TypeCatalogAck, CatalogAck: &CatalogAck{Version: 1}, Image: &Image{Name: "1"}},
		{Type: TypeImage, Image: &Image{Name: "1"}, GeoIP: &GeoIP{Country: "/a", ASN: "/b"}},
		{Type: TypeGrantOut, GrantOut: &GrantOut{Forward: []byte("f")}, Catalog: goodCatalogMsg().Catalog},
	}
	for i, m := range bad {
		var buf bytes.Buffer
		if err := Write(&buf, m, MaxFrameToDNS); err == nil {
			t.Errorf("bad message %d (%s) was written", i, m.Type)
		}
	}
	for _, m := range []*Msg{goodCatalogMsg(), {Type: TypeCatalogAck, CatalogAck: &CatalogAck{Version: 3}}, {Type: TypeCatalogAck, CatalogAck: &CatalogAck{Version: 3, Err: "set"}},
		{Type: TypeGeoIP, GeoIP: &GeoIP{Country: "/a/country.mmdb", ASN: "/a/asn.mmdb"}}} {
		var buf bytes.Buffer
		if err := Write(&buf, m, MaxFrameToDNS); err != nil {
			t.Errorf("%s refused: %v", m.Type, err)
			continue
		}
		back, err := Read(&buf, MaxFrameToDNS)
		if err != nil || back.Type != m.Type {
			t.Errorf("%s did not round trip: %v", m.Type, err)
		}
	}
}

// A reference may be larger than a P4b frame (2,000 rewrites), and it still travels.
func TestCatalogMessageMayExceedAP4bFrame(t *testing.T) {
	m := &Msg{Type: TypeCatalog, Catalog: &Catalog{Ref: bytes.Repeat([]byte{7}, MaxFrame), Paths: []string{"/a"}}}
	var buf bytes.Buffer
	if err := Write(&buf, m, MaxFrameToDNS); err != nil {
		t.Fatalf("a 1 MiB reference was refused: %v", err)
	}
	if _, err := Read(&buf, MaxFrameToDNS); err != nil {
		t.Fatalf("read: %v", err)
	}
}

func TestP6ReadRefusesBytesAfterTheMessage(t *testing.T) {
	good := `{"t":"catalog_ack","catalog_ack":{"v":1}}`
	frame := func(body string) *bytes.Reader {
		var f bytes.Buffer
		f.Write([]byte{0, 0, 0, byte(len(body))})
		f.WriteString(body)
		return bytes.NewReader(f.Bytes())
	}
	if _, err := Read(frame(good+" \n"), MaxFrameFromDNS); err != nil {
		t.Fatalf("white space after the message: %v", err)
	}
	for _, tail := range []string{"}", "]", "{}"} {
		if _, err := Read(frame(good+tail), MaxFrameFromDNS); err == nil {
			t.Errorf("tail %q accepted", tail)
		}
	}
}
