package lockfile

import (
	"bytes"
	"strings"
	"testing"

	"github.com/guttenbergovitz/angry-turnip/internal/types"
)

func TestParsePnpmLockV6ScopedAndPeerSuffixes(t *testing.T) {
	input := `lockfileVersion: '6.0'
importers:
  .:
    dependencies:
      '@babel/core':
        specifier: ^7.24.0
        version: 7.24.0
      express:
        specifier: ^4.18.2
        version: 4.18.2(debug@2.6.9)
    devDependencies:
      vitest:
        specifier: ^1.4.0
        version: 1.4.0(@types/node@20.11.0)
packages:
  /@babel/core@7.24.0:
    dev: false
    dependencies:
      '@babel/parser': 7.24.0
  /@babel/parser@7.24.0:
    dev: false
  /express@4.18.2(debug@2.6.9):
    dev: false
    dependencies:
      body-parser: 1.20.1
      debug: 2.6.9
  /body-parser@1.20.1:
    dev: false
  /debug@2.6.9:
    dev: false
  /vitest@1.4.0(@types/node@20.11.0):
    dev: true
`

	deps, err := ParsePnpmLock(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ParsePnpmLock() error = %v", err)
	}
	if deps.Production["@babel/core"] != "7.24.0" {
		t.Errorf("@babel/core version = %q, want 7.24.0", deps.Production["@babel/core"])
	}
	if deps.Production["express"] != "4.18.2" {
		t.Errorf("express version = %q, want 4.18.2", deps.Production["express"])
	}
	if deps.Development["vitest"] != "1.4.0" {
		t.Errorf("vitest dev version = %q, want 1.4.0", deps.Development["vitest"])
	}

	graph, err := ParsePnpmLockGraph(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ParsePnpmLockGraph() error = %v", err)
	}
	if len(graph.Nodes) != 6 {
		t.Fatalf("expected 6 graph nodes, got %d", len(graph.Nodes))
	}

	babelCore := graph.Nodes["@babel/core@7.24.0"]
	if babelCore == nil || !babelCore.Direct || babelCore.Depth != 0 || babelCore.Type != types.Production {
		t.Errorf("unexpected @babel/core node: %+v", babelCore)
	}
	babelParser := graph.Nodes["@babel/parser@7.24.0"]
	if babelParser == nil || babelParser.Direct || babelParser.Depth != 1 {
		t.Errorf("unexpected @babel/parser node: %+v", babelParser)
	}

	express := graph.Nodes["express@4.18.2"]
	if express == nil || !express.Direct || express.Depth != 0 {
		t.Errorf("unexpected express node: %+v", express)
	}
	bodyParser := graph.Nodes["body-parser@1.20.1"]
	if bodyParser == nil || bodyParser.Direct || bodyParser.Depth != 1 {
		t.Errorf("unexpected body-parser node: %+v", bodyParser)
	}

	vitest := graph.Nodes["vitest@1.4.0"]
	if vitest == nil || !vitest.Direct || vitest.Type != types.Development || vitest.Depth != 0 {
		t.Errorf("unexpected vitest node: %+v", vitest)
	}
}

func TestParsePnpmLockV9UnderscorePeerSuffixAndTransitivePaths(t *testing.T) {
	input := `lockfileVersion: '9.0'
dependencies:
  react-dom: 18.2.0_react@18.2.0
devDependencies:
  '@types/react': 18.2.66
packages:
  react-dom@18.2.0_react@18.2.0:
    dev: false
    dependencies:
      react: 18.2.0
      scheduler: 0.23.0
  react@18.2.0:
    dev: false
  scheduler@0.23.0:
    dev: false
  '@types/react@18.2.66':
    dev: true
`

	deps, err := ParsePnpmLock(bytes.NewReader([]byte(input)))
	if err != nil {
		t.Fatalf("ParsePnpmLock() error = %v", err)
	}
	if deps.Production["react-dom"] != "18.2.0" {
		t.Errorf("react-dom version = %q, want 18.2.0", deps.Production["react-dom"])
	}
	if deps.Development["@types/react"] != "18.2.66" {
		t.Errorf("@types/react version = %q, want 18.2.66", deps.Development["@types/react"])
	}

	graph, err := ParsePnpmLockGraph(bytes.NewReader([]byte(input)))
	if err != nil {
		t.Fatalf("ParsePnpmLockGraph() error = %v", err)
	}

	scheduler := graph.Nodes["scheduler@0.23.0"]
	if scheduler == nil {
		t.Fatalf("expected scheduler@0.23.0 node")
	}

	path := graph.GetVulnerablePath("scheduler@0.23.0")
	if len(path) != 2 || path[0] != "react-dom@18.2.0" || path[1] != "scheduler@0.23.0" {
		t.Errorf("path to scheduler = %v, want [react-dom@18.2.0 scheduler@0.23.0]", path)
	}

	reactDom := graph.Nodes["react-dom@18.2.0"]
	if reactDom == nil || !reactDom.Direct || reactDom.Depth != 0 {
		t.Errorf("unexpected react-dom root node: %+v", reactDom)
	}
}
