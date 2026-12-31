// Package kube reads the images that are running in a cluster.
package kube

import (
	"context"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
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
// An empty context means PatchClock is running inside the cluster it reads,
// and it connects with its pod's service account.
func NewClient(kubeContext string) (kubernetes.Interface, error) {
	cfg, err := restConfig(kubeContext)
	if err != nil {
		return nil, err
	}
	return kubernetes.NewForConfig(cfg)
}

func restConfig(kubeContext string) (*rest.Config, error) {
	if kubeContext == "" {
		cfg, err := rest.InClusterConfig()
		if err != nil {
			return nil, fmt.Errorf("load in-cluster config: %w", err)
		}
		return cfg, nil
	}
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
		clientcmd.NewDefaultClientConfigLoadingRules(),
		&clientcmd.ConfigOverrides{CurrentContext: kubeContext},
	).ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("load kubeconfig context %q: %w", kubeContext, err)
	}
	return cfg, nil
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

	// A CronJob makes a new Job for every run. Report the CronJob, so that
	// waivers and alerts stay attached to it.
	jobs, err := client.BatchV1().Jobs(metav1.NamespaceAll).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list jobs: %w", err)
	}
	cronJob := map[string]string{} // namespace/job -> cronjob
	jobExists := map[string]bool{}
	for _, job := range jobs.Items {
		jobExists[job.Namespace+"/"+job.Name] = true
		for _, ref := range job.OwnerReferences {
			if ref.Kind == "CronJob" {
				cronJob[job.Namespace+"/"+job.Name] = ref.Name
			}
		}
	}

	seen := map[Image]bool{}
	var images []Image
	for _, pod := range pods.Items {
		owner := pod.Annotations[OwnerAnnotation]
		if owner == "" {
			owner = namespaceOwner[pod.Namespace]
		}
		workload := workloadName(pod)
		if name, ok := strings.CutPrefix(workload, "job/"); ok {
			parent, found := cronJob[pod.Namespace+"/"+name], jobExists[pod.Namespace+"/"+name]
			// Deleting a CronJob removes its Job while the pod is still
			// stopping. Its real name can no longer be known, and reporting
			// the Job's name would raise a new alert for a pod on its way out.
			if !found && pod.DeletionTimestamp != nil {
				continue
			}
			if parent != "" {
				workload = "cronjob/" + parent
			}
		}
		specImage := map[string]string{}
		for _, c := range append(pod.Spec.InitContainers, pod.Spec.Containers...) {
			specImage[c.Name] = c.Image
		}
		for _, status := range append(sidecarStatuses(pod), pod.Status.ContainerStatuses...) {
			img := Image{
				Namespace: pod.Namespace,
				Workload:  workload,
				Container: status.Name,
				Image:     status.Image,
				Owner:     owner,
			}
			// For an image pinned by digest the runtime can report a bare
			// hash, which nobody can recognise. Show what the pod asked for.
			if strings.HasPrefix(img.Image, "sha256:") && specImage[status.Name] != "" {
				img.Image = specImage[status.Name]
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

// sidecarStatuses returns the init containers that keep running beside the
// app (restartPolicy: Always). Ordinary init containers have finished.
func sidecarStatuses(pod corev1.Pod) []corev1.ContainerStatus {
	sidecar := map[string]bool{}
	for _, c := range pod.Spec.InitContainers {
		if c.RestartPolicy != nil && *c.RestartPolicy == corev1.ContainerRestartPolicyAlways {
			sidecar[c.Name] = true
		}
	}
	var statuses []corev1.ContainerStatus
	for _, s := range pod.Status.InitContainerStatuses {
		if sidecar[s.Name] {
			statuses = append(statuses, s)
		}
	}
	return statuses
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
