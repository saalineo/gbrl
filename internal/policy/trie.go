package policy

import (
	"path/filepath"
	"strings"
)

type trieNode struct {
	children map[string]*trieNode
	terminal bool
}

// Trie stores allowed filesystem path prefixes.
type Trie struct {
	root *trieNode
}

func NewTrie() *Trie {
	return &Trie{root: &trieNode{children: make(map[string]*trieNode)}}
}

func (t *Trie) Insert(path string) {
	path = filepath.Clean(path)
	parts := splitPath(path)
	node := t.root
	for _, part := range parts {
		child, ok := node.children[part]
		if !ok {
			child = &trieNode{children: make(map[string]*trieNode)}
			node.children[part] = child
		}
		node = child
	}
	node.terminal = true
}

// IsAllowed returns true if path matches an allowed prefix (or if the trie is empty).
func (t *Trie) IsAllowed(path string) bool {
	if len(t.root.children) == 0 {
		return true
	}
	clean := filepath.Clean(path)
	parts := splitPath(clean)
	node := t.root
	for _, part := range parts {
		child, ok := node.children[part]
		if !ok {
			return false
		}
		node = child
		if node.terminal {
			return true
		}
	}
	return node.terminal
}

func splitPath(path string) []string {
	return strings.FieldsFunc(path, func(r rune) bool { return r == '/' || r == '\\' })
}
