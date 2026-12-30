// Package kube reads the images that are running in a cluster.
package kube

import (
	"context"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
)

// Image is one container image running in one workload.
type Image struct {
	Namespace  string
	Workload   string
	Container  string
	Image      string // as written in the pod spec, e.g. nginx:1.21.0
	Repository string // e.g. docker.io/library/nginx
	Digest     string // e.g. sha256:abc...; empty if it cannot be determined
	Owner      string // team to tell; empty if nobody is named
}

// OwnerAnnotation names the owning team. Set it on a namespace, or on a
// pod template to override the namespace for one workload.
const OwnerAnnotation = "patchclock.io/owner"

// NewClient connects using the named kubeconfig context. The context is
// explicit so the tool never reads a cluster you did not mean to point it at.
func NewClient(kubeContext string) (kubernetes.Interface, error) {
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
		clientcmd.NewDefaultClientConfigLoadingRules(),
		&clientcmd.ConfigOverrides{CurrentContext: kubeContext},
	).ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("load kubeconfig context %q: %w", kubeContext, err)
	}
	return kubernetes.NewForConfig(cfg)
}

// SplitImageID splits "repo@sha256:..." into repository and digest.
// Locally loaded images have no repository, so ok is false for them.
func SplitImageID(imageID string) (repository, digest string, ok bool) {
	imageID = strings.TrimPrefix(imageID, "docker-pullable://")
	repository, digest, ok = strings.Cut(imageID, "@")
	if !ok || repository == "" || !strings.HasPrefix(digest, "sha256:") {
		return "", "", false
	}
	return repository, digest, true
}

// RunningImages lists the images of every container in every running pod.
// Replicas of the same workload are reported once.
func RunningImages(ctx context.Context, client kubernetes.Interface) ([]Image, error) {
	pods, err := client.CoreV1().Pods(metav1.NamespaceAll).List(ctx, metav1.ListOptions{
		FieldSelector: "status.phase=Running",
	})
	if err != nil {
		return nil, fmt.Errorf("list pods: %w", err)
	}

	namespaces, err := client.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list namespaces: %w", err)
	}
	namespaceOwner := map[string]string{}
	for _, ns := range namespaces.Items {
		namespaceOwner[ns.Name] = ns.Annotations[OwnerAnnotation]
	}

	seen := map[Image]bool{}
	var images []Image
	for _, pod := range pods.Items {
		owner := pod.Annotations[OwnerAnnotation]
		if owner == "" {
			owner = namespaceOwner[pod.Namespace]
		}
		for _, status := range pod.Status.ContainerStatuses {
			img := Image{
				Namespace: pod.Namespace,
				Workload:  workloadName(pod),
				Container: status.Name,
				Image:     status.Image,
				Owner:     owner,
			}
			if repo, digest, ok := SplitImageID(status.ImageID); ok {
				img.Repository, img.Digest = repo, digest
			}
			if !seen[img] {
				seen[img] = true
				images = append(images, img)
			}
		}
	}
	return images, nil
}

func workloadName(pod corev1.Pod) string {
	if len(pod.OwnerReferences) == 0 {
		return "pod/" + pod.Name
	}
	owner := pod.OwnerReferences[0]
	if owner.Kind == "ReplicaSet" {
		if hash := pod.Labels["pod-template-hash"]; hash != "" {
			return "deployment/" + strings.TrimSuffix(owner.Name, "-"+hash)
		}
	}
	return strings.ToLower(owner.Kind) + "/" + owner.Name
}
