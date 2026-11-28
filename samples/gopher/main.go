// Test subject for Tarnish's Go support, like samples/rusty for Rust: each
// function exercises one thing Go compiles in its own way (register ABI,
// strings and slices as multi-word values, multiple returns, interfaces,
// errors, maps, closures, panics). Kept small so the output is easy to check.
//
// Build:  go build -o ../../target/go/gopher.exe .                     (with DWARF)
//         go build -ldflags="-s -w" -o ../../target/go/gopher-stripped.exe .
package main

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

type Shape interface {
	Area() float64
	Name() string
}

type Rect struct{ W, H float64 }
type Circle struct{ R float64 }

func (r Rect) Area() float64    { return r.W * r.H }
func (r Rect) Name() string     { return "rect" }
func (c *Circle) Area() float64 { return 3.14159 * c.R * c.R }
func (c *Circle) Name() string  { return "circle" }

var ErrEmpty = errors.New("empty input")

//go:noinline
func sum(xs []int) int {
	t := 0
	for _, x := range xs {
		t += x
	}
	return t
}

// Two results come back in RAX and RBX.
//
//go:noinline
func divmod(a, b int) (int, int) {
	return a / b, a % b
}

// A (value, error) pair: error is an interface, two words.
//
//go:noinline
func firstWord(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", ErrEmpty
	}
	if i := strings.IndexByte(s, ' '); i >= 0 {
		return s[:i], nil
	}
	return s, nil
}

// Interface method calls go through the itab.
//
//go:noinline
func totalArea(shapes []Shape) float64 {
	t := 0.0
	for _, s := range shapes {
		t += s.Area()
	}
	return t
}

//go:noinline
func describe(s Shape) string {
	switch v := s.(type) {
	case Rect:
		return fmt.Sprintf("%s %gx%g", v.Name(), v.W, v.H)
	case *Circle:
		return fmt.Sprintf("%s r=%g", v.Name(), v.R)
	}
	return "unknown"
}

//go:noinline
func countWords(text string) map[string]int {
	m := make(map[string]int)
	for _, w := range strings.Fields(text) {
		m[w]++
	}
	return m
}

//go:noinline
func counter() func() int {
	n := 0
	return func() int {
		n++
		return n
	}
}

// Indexing panics with a bounds check.
//
//go:noinline
func pick(xs []int, i int) int {
	return xs[i]
}

//go:noinline
func port() string {
	if p := os.Getenv("PORT"); p != "" {
		return p
	}
	return "8080"
}

// String concatenation calls runtime.concatstring*.
//
//go:noinline
func greet(name string) string {
	return "hello, " + name + "!"
}

// append and make([]int, ...) go through runtime.growslice / makeslice.
//
//go:noinline
func squares(n int) []int {
	out := make([]int, 0, 2)
	for i := 0; i < n; i++ {
		out = append(out, i*i)
	}
	return out
}

// Map reads, comma-ok reads and deletes.
//
//go:noinline
func bump(m map[string]int, k string) (int, bool) {
	m[k]++
	v, ok := m["total"]
	delete(m, "old")
	return v, ok
}

// Channels and a goroutine.
//
//go:noinline
func pipeline(n int) int {
	c := make(chan int, n)
	go func() {
		for i := 0; i < n; i++ {
			c <- i
		}
		close(c)
	}()
	t := 0
	for v := range c {
		t += v
	}
	return t
}

//go:noinline
func mustPositive(x int) int {
	if x < 0 {
		panic("negative")
	}
	return x
}

func main() {
	m := map[string]int{"total": 1}
	v, ok := bump(m, "a")
	fmt.Println(greet("gopher"), squares(4), v, ok, pipeline(4), mustPositive(3))
	xs := []int{3, 1, 4, 1, 5}
	q, r := divmod(sum(xs), 3)
	w, err := firstWord("  hello gopher ")
	shapes := []Shape{Rect{2, 3}, &Circle{1}}
	next := counter()
	next()
	fmt.Println(q, r, w, err, totalArea(shapes), describe(shapes[0]), describe(shapes[1]))
	fmt.Println(len(countWords("a b a")), next(), pick(xs, 2), port())
}
