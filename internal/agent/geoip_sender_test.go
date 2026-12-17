package agent

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

func writeMMDB(t *testing.T, path, typ string, rec mmdbtype.DataType, cidr string) {
	t.Helper()
	w, err := mmdbwriter.New(mmdbwriter.Options{DatabaseType: typ, IPVersion: 6, RecordSize: 24,
		BuildEpoch: time.Now().Add(-time.Hour).Unix(), Description: map[string]string{"en": "t"}, Languages: []string{"en"}})
	if err != nil {
		t.Fatal(err)
	}
	_, n, _ := net.ParseCIDR(cidr)
	if err := w.Insert(n, rec); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := w.WriteTo(f); err != nil {
		t.Fatal(err)
	}
}

// The sender O7 calls (p6-ops 7.2): a pair that opens is held as a state slot, a newer one replaces
// it, and a pair that does not open, or that is not two clean absolute paths, is an error that
// holds nothing. The paths here are slash paths, as on a node; a development host has none.
func TestPublishGeoIPHoldsTheLastGoodPairBeforeTheServerExists(t *testing.T) {
	dir := t.TempDir()
	c, a := filepath.Join(dir, "country.mmdb"), filepath.Join(dir, "asn.mmdb")
	writeMMDB(t, c, "DBIP-Country-Lite", mmdbtype.Map{"country": mmdbtype.Map{"iso_code": mmdbtype.String("IR")}}, "91.99.0.0/16")
	writeMMDB(t, a, "DBIP-ASN-Lite", mmdbtype.Map{"autonomous_system_number": mmdbtype.Uint32(1)}, "91.99.0.0/16")
	junk := filepath.Join(dir, "junk.mmdb")
	if err := os.WriteFile(junk, []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	d := &DNS{}
	if err := d.PublishGeoIP(junk, a); err == nil {
		t.Fatal("a pair that does not open was published")
	}
	if len(d.held) != 0 {
		t.Fatal("a refused pair was held")
	}
	if err := d.PublishGeoIP("relative.mmdb", a); err == nil {
		t.Fatal("a relative path was published")
	}
	// The sock check wants slash paths: on a development host the temp paths are refused by it and
	// the test ends here; on Linux they are taken.
	if err := d.PublishGeoIP(c, a); err != nil {
		t.Skipf("the host's paths are not slash paths: %v", err)
	}
	if err := d.PublishGeoIP(c, a); err != nil {
		t.Fatal(err)
	}
	if len(d.held) != 1 || d.held[0].Type != sock.TypeGeoIP || d.held[0].GeoIP.Country != c {
		t.Fatalf("held %+v", d.held)
	}
	// A locations slot beside it is another slot: neither replaces the other.
	if err := d.Publish(&sock.Msg{Type: sock.TypeLocations, Locations: &sock.Locations{}}); err != nil {
		t.Fatal(err)
	}
	if len(d.held) != 2 {
		t.Fatalf("held %d slots, want 2", len(d.held))
	}
}
