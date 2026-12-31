package kube

import (
	"context"
	"sort"
	"strings"
	"testing"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestSidecarsAreListed(t *testing.T) {
	always := corev1.ContainerRestartPolicyAlways
	p := pod("web", nil)
	p.Spec.InitContainers = []corev1.Container{
		{Name: "setup"},
		{Name: "proxy", RestartPolicy: &always},
	}
	p.Status.InitContainerStatuses = []corev1.ContainerStatus{{Name: "setup"}, {Name: "proxy"}}

	images, err := RunningImages(context.Background(), fake.NewSimpleClientset(p))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, img := range images {
		names = append(names, img.Container)
	}
	sort.Strings(names)
	if got := strings.Join(names, ","); got != "app,proxy" {
		t.Errorf("containers = %s, want app,proxy", got)
	}
}

func TestJobPodsAreNamedAfterTheirCronJob(t *testing.T) {
	fromCron := pod("a", nil)
	fromCron.OwnerReferences = []metav1.OwnerReference{{Kind: "Job", Name: "report-29012345"}}
	oneOff := pod("b", nil)
	oneOff.OwnerReferences = []metav1.OwnerReference{{Kind: "Job", Name: "migrate-2"}}
	job := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{
		Name:            "report-29012345",
		Namespace:       "demo",
		OwnerReferences: []metav1.OwnerReference{{Kind: "CronJob", Name: "report"}},
	}}

	images, err := RunningImages(context.Background(), fake.NewSimpleClientset(fromCron, oneOff, job))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, img := range images {
		names = append(names, img.Workload)
	}
	sort.Strings(names)
	if got := strings.Join(names, ","); got != "cronjob/report,job/migrate-2" {
		t.Errorf("workloads = %s", got)
	}
}

func TestStoppingPodOfADeletedJobIsLeftOut(t *testing.T) {
	stopping := pod("a", nil)
	stopping.OwnerReferences = []metav1.OwnerReference{{Kind: "Job", Name: "report-29012345"}}
	now := metav1.Now()
	stopping.DeletionTimestamp = &now

	images, err := RunningImages(context.Background(), fake.NewSimpleClientset(stopping))
	if err != nil {
		t.Fatal(err)
	}
	if len(images) != 0 {
		t.Errorf("images = %+v, want none", images)
	}
}

func TestBareHashIsShownAsTheImageInTheSpec(t *testing.T) {
	p := pod("web", nil)
	p.Spec.Containers = []corev1.Container{{Name: "app", Image: "ghcr.io/o/app@sha256:aaa"}}
	p.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "app", Image: "sha256:bbb"}}

	images, err := RunningImages(context.Background(), fake.NewSimpleClientset(p))
	if err != nil {
		t.Fatal(err)
	}
	if len(images) != 1 || images[0].Image != "ghcr.io/o/app@sha256:aaa" {
		t.Errorf("images = %+v", images)
	}
}
