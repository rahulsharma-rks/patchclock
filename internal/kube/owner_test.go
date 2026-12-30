package kube

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func pod(name string, annotations map[string]string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "demo", Annotations: annotations},
		Status: corev1.PodStatus{
			Phase:             corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{{Name: "app"}},
		},
	}
}

func TestOwnerPrefersPodOverNamespace(t *testing.T) {
	client := fake.NewSimpleClientset(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
			Name:        "demo",
			Annotations: map[string]string{OwnerAnnotation: "web-team"},
		}},
		pod("inherits", nil),
		pod("overrides", map[string]string{OwnerAnnotation: "payments-team"}),
	)

	images, err := RunningImages(context.Background(), client)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, img := range images {
		got[img.Workload] = img.Owner
	}
	if got["pod/inherits"] != "web-team" || got["pod/overrides"] != "payments-team" {
		t.Errorf("owners = %v", got)
	}
}
