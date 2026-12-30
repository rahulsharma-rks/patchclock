package kube

import "testing"

func TestSplitImageID(t *testing.T) {
	tests := []struct {
		in, repo, digest string
		ok               bool
	}{
		{"docker.io/library/nginx@sha256:abc", "docker.io/library/nginx", "sha256:abc", true},
		{"docker-pullable://nginx@sha256:abc", "nginx", "sha256:abc", true},
		{"sha256:abc", "", "", false},
		{"", "", "", false},
	}
	for _, tt := range tests {
		repo, digest, ok := SplitImageID(tt.in)
		if repo != tt.repo || digest != tt.digest || ok != tt.ok {
			t.Errorf("SplitImageID(%q) = %q, %q, %v", tt.in, repo, digest, ok)
		}
	}
}
