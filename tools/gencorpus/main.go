// Command gencorpus builds a large synthetic corpus of npm/PyPI-style tarballs
// for load testing the batch scanner, and scores batch results against it.
//
//	go run ./tools/gencorpus gen   --n 10000 --malicious 0.02 --dupes 0.05 --out /tmp/corpus
//	go run ./cmd/sentinelpkg batch /tmp/corpus --out /tmp/results.jsonl --summary /tmp/summary.json
//	go run ./tools/gencorpus score --labels /tmp/corpus/labels.json --results /tmp/results.jsonl
//
// Packages are derived from the defanged fixtures in testdata/dataset: benign
// ones get realistic filler (many source files, docs, minified bundles), and
// malicious ones are mutated (renamed identifiers, moved files, reformatted) so
// the run measures throughput and rule robustness, not memorised bytes.
// This is synthetic data: real-world numbers come from `sentinelpkg fetch`.
package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: gencorpus gen|score ...")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "gen":
		gen(os.Args[2:])
	case "score":
		score(os.Args[2:])
	default:
		os.Exit(2)
	}
}

type fixture struct {
	name  string
	label string
	files map[string]string
}

func loadFixtures(dir string) []fixture {
	var rows []struct{ Name, Label string }
	b, err := os.ReadFile(filepath.Join(dir, "labels.json"))
	must(err)
	must(json.Unmarshal(b, &rows))
	labels := map[string]string{}
	for _, r := range rows {
		labels[r.Name] = r.Label
	}
	var out []fixture
	names := make([]string, 0, len(labels))
	for n := range labels {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		f := fixture{name: n, label: labels[n], files: map[string]string{}}
		root := filepath.Join(dir, n)
		filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err == nil && d.Type().IsRegular() {
				rel, _ := filepath.Rel(root, p)
				data, _ := os.ReadFile(p)
				f.files[filepath.ToSlash(rel)] = string(data)
			}
			return nil
		})
		out = append(out, f)
	}
	return out
}

var words = strings.Fields("util core parse format color logger config http client stream buffer cache retry auth token schema model task queue render")

func ident(r *rand.Rand) string {
	return words[r.Intn(len(words))] + words[r.Intn(len(words))] + fmt.Sprint(r.Intn(100))
}

// filler adds ordinary package content so file counts and sizes look real.
func filler(r *rand.Rand, files map[string]string, py bool) {
	n := 3 + r.Intn(25)
	for i := 0; i < n; i++ {
		id := ident(r)
		if py {
			files[fmt.Sprintf("src/%s/%s.py", id[:4], id)] = fmt.Sprintf("def %s(x):\n    \"\"\"Return x transformed.\"\"\"\n    return [v * %d for v in x]\n\nclass %s:\n    pass\n", id, r.Intn(9)+1, strings.Title(id))
		} else {
			files[fmt.Sprintf("lib/%s.js", id)] = fmt.Sprintf("'use strict';\nfunction %s(a, b) { return a + b * %d; }\nmodule.exports = { %s };\n", id, r.Intn(9)+1, id)
		}
	}
	readme := "README.md"
	if _, ok := files[readme]; ok {
		readme = "docs/USAGE.md" // never overwrite a fixture's own README (it may carry the signal)
	}
	files[readme] = "# " + ident(r) + "\n\n" + strings.Repeat("Usage notes and examples. ", 20+r.Intn(200))
	if !py && r.Intn(4) == 0 { // a minified bundle: long single line, ordinary code
		var sb strings.Builder
		for i := 0; i < 400+r.Intn(1500); i++ {
			fmt.Fprintf(&sb, "function %s(n){return n*%d}", ident(r), i%97)
		}
		files["dist/bundle.min.js"] = sb.String()
	}
}

// mutate renames the package and reformats files so detection cannot key on exact bytes.
func mutate(r *rand.Rand, f fixture) map[string]string {
	out := map[string]string{}
	newName := ident(r)
	for p, body := range f.files {
		b := strings.ReplaceAll(body, "\n", "\n"+strings.Repeat(" ", r.Intn(2)))
		b = strings.ReplaceAll(b, `"name": "`, `"name": "`+newName+"-")
		out[p] = b
	}
	return out
}

func gen(args []string) {
	fs := flag.NewFlagSet("gen", flag.ExitOnError)
	n := fs.Int("n", 10000, "packages")
	mal := fs.Float64("malicious", 0.02, "malicious fraction")
	dup := fs.Float64("dupes", 0.05, "fraction that are byte-identical re-uploads")
	hard := fs.Float64("hard", 0.02, "fraction of benign packages drawn from the hard-negative fixtures (b05, b06)")
	out := fs.String("out", "corpus", "output dir")
	fixtures := fs.String("fixtures", "testdata/dataset", "fixture dataset")
	seed := fs.Int64("seed", 1, "random seed")
	_ = fs.Parse(args)
	must(os.MkdirAll(*out, 0o755))
	r := rand.New(rand.NewSource(*seed))
	fx := loadFixtures(*fixtures)
	var good, hardNeg, bad []fixture
	for _, f := range fx {
		switch {
		case f.label == "malicious":
			bad = append(bad, f)
		case strings.HasPrefix(f.name, "b05") || strings.HasPrefix(f.name, "b06"):
			hardNeg = append(hardNeg, f) // benign but built to look malicious: known false positives
		default:
			good = append(good, f)
		}
	}
	labels := map[string]string{}
	var prev []byte
	for i := 0; i < *n; i++ {
		name := fmt.Sprintf("pkg%06d.tgz", i)
		var data []byte
		if prev != nil && r.Float64() < *dup {
			data = prev // identical re-upload: the scanner should dedupe it
			labels[name] = labels[fmt.Sprintf("pkg%06d.tgz", i-1)]
		} else {
			var files map[string]string
			if r.Float64() < *mal {
				f := bad[r.Intn(len(bad))]
				files, labels[name] = mutate(r, f), "malicious"
			} else {
				f := good[r.Intn(len(good))]
				if len(hardNeg) > 0 && r.Float64() < *hard {
					f = hardNeg[r.Intn(len(hardNeg))]
				}
				files, labels[name] = mutate(r, f), "benign"
			}
			_, py := files["setup.py"]
			if _, ok := files["pyproject.toml"]; ok {
				py = true
			}
			filler(r, files, py)
			data = tgz(files)
		}
		must(os.WriteFile(filepath.Join(*out, name), data, 0o644))
		prev = data
	}
	b, _ := json.Marshal(labels)
	must(os.WriteFile(filepath.Join(*out, "labels.json"), b, 0o644))
	fmt.Fprintf(os.Stderr, "wrote %d packages to %s\n", *n, *out)
}

func tgz(files map[string]string) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	names := make([]string, 0, len(files))
	for p := range files {
		names = append(names, p)
	}
	sort.Strings(names)
	for _, p := range names {
		b := files[p]
		tw.WriteHeader(&tar.Header{Name: "package/" + p, Mode: 0o644, Size: int64(len(b)), Typeflag: tar.TypeReg})
		tw.Write([]byte(b))
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func score(args []string) {
	fs := flag.NewFlagSet("score", flag.ExitOnError)
	lp := fs.String("labels", "", "labels.json from gen")
	rp := fs.String("results", "", "results.jsonl from batch")
	_ = fs.Parse(args)
	var labels map[string]string
	b, err := os.ReadFile(*lp)
	must(err)
	must(json.Unmarshal(b, &labels))
	f, err := os.Open(*rp)
	must(err)
	defer f.Close()
	verdict := map[string]string{}
	var dupes []struct{ name, of string }
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		var r struct {
			Input, Verdict, Error string
			DuplicateOf           string `json:"duplicate_of"`
		}
		must(json.Unmarshal(sc.Bytes(), &r))
		name := filepath.Base(r.Input)
		if r.DuplicateOf != "" {
			dupes = append(dupes, struct{ name, of string }{name, filepath.Base(r.DuplicateOf)})
			continue
		}
		verdict[name] = r.Verdict
	}
	for _, d := range dupes { // a duplicate inherits the verdict of the artifact it repeats
		verdict[d.name] = verdict[d.of]
	}
	var tp, fp, tn, fn int
	for name, label := range labels {
		v := verdict[name]
		switch {
		case label == "malicious" && v == "malicious":
			tp++
		case label == "malicious":
			fn++
		case v == "malicious":
			fp++
		default:
			tn++
		}
	}
	prec, rec, fpr := ratio(tp, tp+fp), ratio(tp, tp+fn), ratio(fp, fp+tn)
	out := map[string]any{"total": len(labels), "tp": tp, "fp": fp, "tn": tn, "fn": fn, "precision": prec, "recall": rec, "fpr": fpr, "synthetic": true}
	j, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(j))
}

func ratio(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return float64(a) / float64(b)
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
