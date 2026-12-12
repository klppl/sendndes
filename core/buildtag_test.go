package core

import (
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestNoDeterministicHookInReleaseBuild checks SPEC 10.9: fixed keys, ids and
// nonces exist only in test code behind the ndes_testvectors tag.
func TestNoDeterministicHookInReleaseBuild(t *testing.T) {
	const genFile = "gen_vectors_test.go"
	plain := build.Default
	plain.BuildTags = nil
	tagged := build.Default
	tagged.BuildTags = []string{"ndes_testvectors"}

	pkg, err := plain.ImportDir(".", 0)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(pkg.TestGoFiles, genFile) || !slices.Contains(pkg.IgnoredGoFiles, genFile) {
		t.Errorf("%s is built without the tag", genFile)
	}
	tpkg, err := tagged.ImportDir(".", 0)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(tpkg.TestGoFiles, genFile) {
		t.Errorf("%s is not a test file under the tag", genFile)
	}

	// No non-test file anywhere in the module mentions the tag.
	err = filepath.WalkDir("..", func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "testvectors") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(src), "ndes_testvectors") {
			t.Errorf("%s mentions ndes_testvectors", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// No exported function in the release package takes a key, id, nonce,
	// salt or random source as a parameter. Pure path formatting is allowed.
	allowed := []string{"ObjectPath", "InboxName", "RecordName", "RecordPath"}
	forbidden := []string{"fk", "fileid", "id", "nonce", "wrapnonce", "metanonce", "ephpriv", "salt", "rand", "random", "seed"}
	fset := token.NewFileSet()
	for _, f := range pkg.GoFiles {
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || !fn.Name.IsExported() || slices.Contains(allowed, fn.Name.Name) {
				continue
			}
			for _, field := range fn.Type.Params.List {
				for _, name := range field.Names {
					if slices.Contains(forbidden, strings.ToLower(name.Name)) {
						t.Errorf("%s: exported %s takes %s", f, fn.Name.Name, name.Name)
					}
				}
			}
		}
	}
}

// TestReleaseFloor builds and runs a small program against this package
// without any tag: outside `go test` the 1 GiB floor applies and a 64 MiB
// vault.json is unsupported (SPEC 4.2).
func TestReleaseFloor(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a program")
	}
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	gomod, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	gosum, _ := os.ReadFile(filepath.Join(root, "go.sum"))
	// The main module's go line and requirements, so nothing is downloaded.
	rest := string(gomod[strings.Index(string(gomod), "\ngo ")+1:])
	mod := "module floorcheck\n\n" + rest + "\nrequire github.com/klppl/sendndes v0.0.0\n\nreplace github.com/klppl/sendndes => " + root + "\n"
	prog := `package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/klppl/sendndes/core"
)

func main() {
	c := core.Config{KDF: core.KDFParams{T: 3, MKiB: core.KDFTestMinMKiB}}
	_, err := core.ParseConfig(c.Marshal())
	fmt.Print(errors.Is(err, core.ErrUnsupported))
	os.Exit(0)
}
`
	for name, data := range map[string]string{"go.mod": mod, "go.sum": string(gosum), "main.go": prog} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("go", "run", "-mod=mod", ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOFLAGS=", "GOPROXY=off", "GOWORK=off")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go run: %v\n%s", err, out)
	}
	if string(out) != "true" {
		t.Fatalf("a release build accepted a 64 MiB vault.json (%q)", out)
	}
}
