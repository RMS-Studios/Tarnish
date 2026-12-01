// Writes crates/tarnish/src/gostd.tsv: the signatures of the Go standard
// library's exported functions and methods, so Tarnish can type calls to them
// in stripped Go binaries (which keep function names but no types).
//
//	cd scripts/gostd && go run . > ../../crates/tarnish/src/gostd.tsv
//
// The standard library's API only grows, so one table serves every Go
// version. Each line is
//
//	<symbol>\t<params>\t<results>
//
// where <symbol> is the name as the function table spells it
// (`strings.TrimSpace`, `strings.(*Builder).WriteString`, `time.Time.Format`),
// and params and results are `;`-separated `name:type:layout` entries (results
// without the name). The layout says how the value is passed in registers:
//
//	s string   l slice   i interface   p pointer, map, chan or func
//	b bool     i1 i2 i4 i8 / u1 u2 u4 u8 integers   f4 f8 floats
//	{a,b,...}  a struct of those, in field order
//
// Functions with a value the register ABI can't carry (arrays, padded
// structs) or generic type parameters are left out.
package main

import (
	"fmt"
	"go/importer"
	"go/token"
	"go/types"
	"os"
	"sort"
	"strings"
)

var packages = []string{
	"bufio", "bytes", "cmp", "context", "crypto/md5", "crypto/rand", "crypto/sha1", "crypto/sha256", "crypto/sha512",
	"encoding/base64", "encoding/binary", "encoding/csv", "encoding/hex", "encoding/json", "errors", "flag", "fmt",
	"hash/crc32", "io", "io/fs", "log", "math", "math/bits", "math/rand", "net", "net/http", "net/url", "os",
	"os/exec", "os/signal", "path", "path/filepath", "reflect", "regexp", "runtime", "sort", "strconv", "strings",
	"sync", "sync/atomic", "syscall", "time", "unicode", "unicode/utf8", "unicode/utf16",
}

func main() {
	fset := token.NewFileSet()
	imp := importer.ForCompiler(fset, "source", nil)
	var lines []string
	for _, path := range packages {
		pkg, err := imp.Import(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "skip %s: %v\n", path, err)
			continue
		}
		scope := pkg.Scope()
		for _, name := range scope.Names() {
			obj := scope.Lookup(name)
			if !obj.Exported() {
				continue
			}
			switch o := obj.(type) {
			case *types.Func:
				if l, ok := line(path+"."+name, o.Type().(*types.Signature), nil); ok {
					lines = append(lines, l)
				}
			case *types.TypeName:
				named, ok := o.Type().(*types.Named)
				if !ok || named.TypeParams().Len() > 0 {
					continue
				}
				for i := 0; i < named.NumMethods(); i++ {
					m := named.Method(i)
					if !m.Exported() {
						continue
					}
					sig := m.Type().(*types.Signature)
					recv := sig.Recv()
					sym := path + "." + name + "." + m.Name()
					if _, ptr := recv.Type().(*types.Pointer); ptr {
						sym = path + ".(*" + name + ")." + m.Name()
					}
					if l, ok := line(sym, sig, recv); ok {
						lines = append(lines, l)
					}
				}
			}
		}
	}
	sort.Strings(lines)
	for _, l := range lines {
		fmt.Println(l)
	}
}

func line(sym string, sig *types.Signature, recv *types.Var) (string, bool) {
	if sig.TypeParams().Len() > 0 || sig.RecvTypeParams().Len() > 0 {
		return "", false
	}
	var params, results []string
	if recv != nil {
		e, ok := entry(recv.Name(), "recv", recv.Type(), true)
		if !ok {
			return "", false
		}
		params = append(params, e)
	}
	for i := 0; i < sig.Params().Len(); i++ {
		p := sig.Params().At(i)
		t := p.Type()
		e, ok := entry(p.Name(), fmt.Sprintf("p%d", i+1), t, true)
		if !ok {
			return "", false
		}
		if sig.Variadic() && i == sig.Params().Len()-1 {
			e = strings.Replace(e, ":[]", ":...", 1)
		}
		params = append(params, e)
	}
	for i := 0; i < sig.Results().Len(); i++ {
		r := sig.Results().At(i)
		e, ok := entry("", "", r.Type(), false)
		if !ok {
			return "", false
		}
		results = append(results, e)
	}
	return sym + "\t" + strings.Join(params, ";") + "\t" + strings.Join(results, ";"), true
}

func entry(name, fallback string, t types.Type, named bool) (string, bool) {
	lay, ok := layout(t)
	if !ok {
		return "", false
	}
	ts := types.TypeString(t, func(p *types.Package) string { return p.Name() })
	if strings.ContainsAny(ts, "\t;:") {
		// Anonymous structs and func types: spell them generically.
		switch {
		case strings.HasPrefix(ts, "func"):
			ts = "func"
		case strings.HasPrefix(ts, "struct"):
			ts = "struct"
		default:
			return "", false
		}
	}
	if !named {
		return ts + ":" + lay, true
	}
	if name == "" || name == "_" {
		name = fallback
	}
	return name + ":" + ts + ":" + lay, true
}

func layout(t types.Type) (string, bool) {
	switch u := t.Underlying().(type) {
	case *types.Basic:
		switch u.Kind() {
		case types.Bool:
			return "b", true
		case types.Int8:
			return "i1", true
		case types.Int16:
			return "i2", true
		case types.Int32:
			return "i4", true
		case types.Int, types.Int64:
			return "i8", true
		case types.Uint8:
			return "u1", true
		case types.Uint16:
			return "u2", true
		case types.Uint32:
			return "u4", true
		case types.Uint, types.Uint64, types.Uintptr:
			return "u8", true
		case types.Float32:
			return "f4", true
		case types.Float64:
			return "f8", true
		case types.Complex64:
			return "{f4,f4}", true
		case types.Complex128:
			return "{f8,f8}", true
		case types.String:
			return "s", true
		case types.UnsafePointer:
			return "p", true
		}
		return "", false
	case *types.Pointer, *types.Map, *types.Chan, *types.Signature:
		return "p", true
	case *types.Slice:
		return "l", true
	case *types.Interface:
		return "i", true
	case *types.Struct:
		var parts []string
		var off int64
		sizes := types.SizesFor("gc", "amd64")
		for i := 0; i < u.NumFields(); i++ {
			f := u.Field(i)
			sz := sizes.Sizeof(f.Type())
			if sz == 0 {
				continue
			}
			al := sizes.Alignof(f.Type())
			if off%al != 0 {
				return "", false // padding
			}
			l, ok := layout(f.Type())
			if !ok {
				return "", false
			}
			parts = append(parts, l)
			off += sz
		}
		if off != sizes.Sizeof(u) {
			return "", false // trailing padding
		}
		if len(parts) == 0 {
			return "{}", true
		}
		return "{" + strings.Join(parts, ",") + "}", true
	case *types.Array:
		switch u.Len() {
		case 0:
			return "{}", true
		case 1:
			return layout(u.Elem())
		}
		return "", false
	}
	return "", false
}
