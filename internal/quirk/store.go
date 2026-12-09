package quirk

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/YangXuran/keep-my-token/internal/redactor"
	"gopkg.in/yaml.v3"
)

var ErrRecipeNotFound = errors.New("quirk recipe not found")

// Store manages ~/.kmt/quirks/<id>.yaml (login recipes) and ~/.kmt/quirks/<id>.md (Agent skill notes).
type Store struct {
	dir string
}

func NewStore(quirksDir string) *Store {
	return &Store{dir: quirksDir}
}

func sanitizeID(id string) string {
	r := strings.NewReplacer("/", "_", "\\", "_", "..", "_")
	return r.Replace(strings.TrimSpace(id))
}

func (s *Store) RecipePath(id string) string {
	return filepath.Join(s.dir, sanitizeID(id)+".yaml")
}

func (s *Store) NotePath(id string) string {
	return filepath.Join(s.dir, sanitizeID(id)+".md")
}

func (s *Store) HasRecipe(id string) bool {
	_, err := os.Stat(s.RecipePath(id))
	return err == nil
}

func (s *Store) HasNote(id string) bool {
	_, err := os.Stat(s.NotePath(id))
	return err == nil
}

// LoadRecipe loads the structured login recipe for id.
func (s *Store) LoadRecipe(id string) (*Recipe, error) {
	data, err := os.ReadFile(s.RecipePath(id))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrRecipeNotFound, id)
		}
		return nil, err
	}
	var rec Recipe
	if err := yaml.Unmarshal(data, &rec); err != nil {
		return nil, fmt.Errorf("parse quirk recipe %s: %w", id, err)
	}
	if rec.ID == "" {
		rec.ID = id
	}
	if rec.Transport == "" {
		rec.Transport = "ssh"
	}
	return &rec, nil
}

// SaveRecipe writes the structured login recipe to ~/.kmt/quirks/<id>.yaml.
func (s *Store) SaveRecipe(rec *Recipe) error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	if rec.Transport == "" {
		rec.Transport = "ssh"
	}
	data, err := yaml.Marshal(rec)
	if err != nil {
		return err
	}
	return os.WriteFile(s.RecipePath(rec.ID), data, 0o600)
}

// LoadNote loads the Markdown Agent Skill note for id (returns empty string if not present).
func (s *Store) LoadNote(id string) (string, error) {
	data, err := os.ReadFile(s.NotePath(id))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	return string(data), nil
}

// AppendNote records a new agent-discovered quirk note into ~/.kmt/quirks/<id>.md.
// If scrub is provided, any secret values are automatically redacted before writing to disk.
func (s *Store) AppendNote(id string, text string, scrub *redactor.Redactor) error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	cleaned := strings.TrimSpace(text)
	if cleaned == "" {
		return errors.New("note text cannot be empty")
	}
	if scrub != nil {
		cleaned = scrub.ScrubString(cleaned)
	}

	path := s.NotePath(id)
	existing, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}

	now := time.Now().Format("2006-01-02 15:04")
	var content string
	if len(existing) == 0 {
		content = fmt.Sprintf("---\ncredential_id: %s\nupdated_at: %s\n---\n\n# %s Quirk Notes\n\n- [%s] %s\n",
			id, time.Now().Format("2006-01-02"), id, now, cleaned)
	} else {
		content = strings.TrimRight(string(existing), "\n") + fmt.Sprintf("\n- [%s] %s\n", now, cleaned)
	}
	return os.WriteFile(path, []byte(content), 0o600)
}

// ListIDs returns all quirk IDs (union of .yaml and .md files).
func (s *Store) ListIDs() ([]string, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	seen := make(map[string]struct{})
	var ids []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		var id string
		switch {
		case strings.HasSuffix(name, ".yaml"):
			id = strings.TrimSuffix(name, ".yaml")
		case strings.HasSuffix(name, ".md"):
			id = strings.TrimSuffix(name, ".md")
		default:
			continue
		}
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			ids = append(ids, id)
		}
	}
	return ids, nil
}
