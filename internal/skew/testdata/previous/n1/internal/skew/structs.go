package skew

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"strings"
)

var JSONTypes = map[string][]string{
	"internal/xray":  {"persisted", "runRec", "retiredRec", "drainRec", "trialRec", "wantedFile", "wantedRec", "goodRec"},
	"cmd/ctrlz-node": {"hubEntry"},
}

func Structs(repo string) (map[string][]string, error) {
	out := map[string][]string{}
	for dir, types := range JSONTypes {
		want := map[string]bool{}
		for _, t := range types {
			want[t] = true
		}
		ents, err := os.ReadDir(filepath.Join(repo, filepath.FromSlash(dir)))
		if err != nil {
			return nil, err
		}
		fset := token.NewFileSet()
		for _, e := range ents {
			if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
				continue
			}
			f, err := parser.ParseFile(fset, filepath.Join(repo, filepath.FromSlash(dir), e.Name()), nil, 0)
			if err != nil {
				return nil, err
			}
			ast.Inspect(f, func(n ast.Node) bool {
				ts, ok := n.(*ast.TypeSpec)
				if !ok || !want[ts.Name.Name] {
					return true
				}
				st, ok := ts.Type.(*ast.StructType)
				if !ok {
					return true
				}
				lines := []string{}
				for _, field := range st.Fields.List {
					var typ bytes.Buffer
					_ = printer.Fprint(&typ, fset, field.Type)
					tag := ""
					if field.Tag != nil {
						tag = field.Tag.Value
					}
					for _, name := range field.Names {
						if name.IsExported() {
							lines = append(lines, name.Name+" "+typ.String()+" "+tag)
						}
					}
				}
				out[dir+"."+ts.Name.Name] = lines
				return true
			})
		}
	}
	return out, nil
}
