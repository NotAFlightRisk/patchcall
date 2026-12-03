package source

import (
	"fmt"
	"os"
)

// Inventory reads a hand-written list of apps, for things that don't run in Docker
func Inventory(file string) ([]Workload, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	type entry struct {
		Name    string `yaml:"name"`
		Image   string `yaml:"image"`
		Repo    string `yaml:"repo"`
		Version string `yaml:"version"`
	}
	var entries []entry
	if err := strict(raw, &entries); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	out := make([]Workload, 0, len(entries))
	for _, e := range entries {
		if e.Image == "" && e.Repo == "" {
			return nil, fmt.Errorf("%s: %q needs an image or a repo", file, e.Name)
		}
		out = append(out, Workload{Name: e.Name, Image: e.Image, Repo: e.Repo, Version: e.Version})
	}
	return out, nil
}
