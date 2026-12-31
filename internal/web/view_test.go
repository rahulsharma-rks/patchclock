package web

import "testing"

func TestImageParts(t *testing.T) {
	for ref, want := range map[string][2]string{
		"nginx:alpine":                            {"", "nginx:alpine"},
		"docker.io/library/nginx:1.25.3":          {"docker.io/library/", "nginx:1.25.3"},
		"ghcr.io/a/b@sha256:0123456789abcdef0123": {"ghcr.io/a/", "b@sha256:0123456789ab"},
	} {
		if got := [2]string{imageRegistry(ref), imageName(ref)}; got != want {
			t.Errorf("%s: got %q, want %q", ref, got, want)
		}
	}
}
