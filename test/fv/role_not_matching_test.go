/*
Copyright 2026. projectsveltos.io. All rights reserved.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package fv_test

import (
	"context"
	"fmt"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	libsveltosv1beta1 "github.com/projectsveltos/libsveltos/api/v1beta1"
)

// Serial: the spec adds and removes labels on the shared workload cluster, which triggers reconciliations of
// every RoleRequest running in parallel.
var _ = Describe("RoleRequest for a cluster not matching anymore", Serial, Label("FV", "PULLMODE"), func() {
	const (
		namePrefix = "rolerequest-not-matching-"
		labelValue = "ok"
	)

	setClusterLabel := func(labelKey string, add bool) {
		Expect(retry.RetryOnConflict(retry.DefaultRetry, func() error {
			currentCluster := &unstructured.Unstructured{}
			currentCluster.SetGroupVersionKind(kindWorkloadCluster.GroupVersionKind())
			err := k8sClient.Get(context.TODO(),
				types.NamespacedName{Namespace: kindWorkloadCluster.GetNamespace(), Name: kindWorkloadCluster.GetName()},
				currentCluster)
			if err != nil {
				return err
			}
			labels := currentCluster.GetLabels()
			if labels == nil {
				labels = map[string]string{}
			}
			if add {
				labels[labelKey] = labelValue
			} else {
				delete(labels, labelKey)
			}
			currentCluster.SetLabels(labels)
			return k8sClient.Update(context.TODO(), currentCluster)
		})).To(Succeed())
	}

	getClusterInfo := func(roleRequestName string) *libsveltosv1beta1.ClusterInfo {
		roleRequest := &libsveltosv1beta1.RoleRequest{}
		Expect(k8sClient.Get(context.TODO(), types.NamespacedName{Name: roleRequestName}, roleRequest)).To(Succeed())
		for i := range roleRequest.Status.ClusterInfo {
			cInfo := &roleRequest.Status.ClusterInfo[i]
			if cInfo.Cluster.Namespace == kindWorkloadCluster.GetNamespace() &&
				cInfo.Cluster.Name == kindWorkloadCluster.GetName() {

				return cInfo
			}
		}
		return nil
	}

	exists := func(workloadClient client.Client, namespace, name string, obj client.Object) func() bool {
		return func() bool {
			err := workloadClient.Get(context.TODO(), types.NamespacedName{Namespace: namespace, Name: name}, obj)
			if err != nil {
				Expect(apierrors.IsNotFound(err)).To(BeTrue())
				return false
			}
			return true
		}
	}

	createNamespace := func(workloadClient client.Client) string {
		name := randomString()
		Byf("Create namespace %s in the workload cluster", name)
		Expect(workloadClient.Create(context.TODO(),
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}})).To(Succeed())
		return name
	}

	It("Removes what was deployed, updates the status and releases the ServiceAccount namespace", func() {
		workloadClient, err := getKindWorkloadClusterKubeconfig()
		Expect(err).To(BeNil())

		// Labels only used by this spec, so only this spec's RoleRequests match the cluster
		firstLabel := randomString()
		secondLabel := randomString()
		firstNamespace := createNamespace(workloadClient)
		secondNamespace := createNamespace(workloadClient)

		saNamespace := randomString()
		saName := randomString()
		saNameInManagedCluster := getServiceAccountNameInManagedCluster(saNamespace, saName)

		roleNamespace := randomString()
		roleName := randomString()
		configMapNamespace := randomString()
		Expect(k8sClient.Create(context.TODO(),
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: configMapNamespace}})).To(Succeed())
		configMap := createConfigMapWithPolicy(configMapNamespace, namePrefix+randomString(),
			fmt.Sprintf(editRoleTemplate, roleName, roleNamespace))
		Expect(k8sClient.Create(context.TODO(), configMap)).To(Succeed())

		Byf("Adding labels %s and %s to the cluster", firstLabel, secondLabel)
		setClusterLabel(firstLabel, true)
		setClusterLabel(secondLabel, true)
		DeferCleanup(func() {
			setClusterLabel(firstLabel, false)
			setClusterLabel(secondLabel, false)
		})

		Byf("Create a RoleRequest matching label %s, with the ServiceAccount in namespace %s", firstLabel, firstNamespace)
		first := getRoleRequest(namePrefix, saNamespace, saName, map[string]string{firstLabel: labelValue})
		first.Spec.ManagedClusterServiceAccountNamespace = firstNamespace
		first.Spec.RoleRefs = []libsveltosv1beta1.PolicyRef{
			{
				Kind:      string(libsveltosv1beta1.ConfigMapReferencedResourceKind),
				Namespace: configMap.Namespace,
				Name:      configMap.Name,
			},
		}
		Expect(k8sClient.Create(context.TODO(), first)).To(Succeed())

		Byf("Verifying RoleRequest %s is deployed", first.Name)
		Eventually(func() bool {
			clusterInfo := getClusterInfo(first.Name)
			return clusterInfo != nil && clusterInfo.Status == libsveltosv1beta1.SveltosStatusProvisioned
		}, timeout, pollingInterval).Should(BeTrue())
		Eventually(exists(workloadClient, firstNamespace, saNameInManagedCluster, &corev1.ServiceAccount{}),
			timeout, pollingInterval).Should(BeTrue())
		Eventually(exists(workloadClient, roleNamespace, roleName, &rbacv1.Role{}),
			timeout, pollingInterval).Should(BeTrue())

		Byf("Create a RoleRequest matching label %s, asking namespace %s for the same ServiceAccount", secondLabel,
			secondNamespace)
		second := getRoleRequest(namePrefix, saNamespace, saName, map[string]string{secondLabel: labelValue})
		second.Spec.ManagedClusterServiceAccountNamespace = secondNamespace
		Expect(k8sClient.Create(context.TODO(), second)).To(Succeed())

		Byf("Verifying RoleRequest %s reports the namespace conflict", second.Name)
		Eventually(func() bool {
			clusterInfo := getClusterInfo(second.Name)
			return clusterInfo != nil && clusterInfo.Status == libsveltosv1beta1.SveltosStatusFailed
		}, timeout, pollingInterval).Should(BeTrue())

		Byf("Removing label %s: cluster does not match RoleRequest %s anymore", firstLabel, first.Name)
		setClusterLabel(firstLabel, false)

		Byf("Verifying what RoleRequest %s deployed is removed from the cluster", first.Name)
		Eventually(exists(workloadClient, firstNamespace, saNameInManagedCluster, &corev1.ServiceAccount{}),
			timeout, pollingInterval).Should(BeFalse())
		Eventually(exists(workloadClient, roleNamespace, roleName, &rbacv1.Role{}),
			timeout, pollingInterval).Should(BeFalse())
		Eventually(exists(workloadClient, roleNamespace, roleName, &rbacv1.RoleBinding{}),
			timeout, pollingInterval).Should(BeFalse())

		Byf("Verifying the cluster is not in RoleRequest %s status anymore", first.Name)
		Eventually(func() bool {
			return getClusterInfo(first.Name) == nil
		}, timeout, pollingInterval).Should(BeTrue())

		Byf("Verifying the ServiceAccount namespace is released: RoleRequest %s is now deployed", second.Name)
		Eventually(func() bool {
			clusterInfo := getClusterInfo(second.Name)
			return clusterInfo != nil && clusterInfo.Status == libsveltosv1beta1.SveltosStatusProvisioned
		}, timeout, pollingInterval).Should(BeTrue())
		Eventually(exists(workloadClient, secondNamespace, saNameInManagedCluster, &corev1.ServiceAccount{}),
			timeout, pollingInterval).Should(BeTrue())

		Byf("Deleting RoleRequest %s so the ServiceAccount namespace is free again", second.Name)
		Expect(k8sClient.Delete(context.TODO(), second)).To(Succeed())
		Eventually(exists(workloadClient, secondNamespace, saNameInManagedCluster, &corev1.ServiceAccount{}),
			timeout, pollingInterval).Should(BeFalse())

		Byf("Adding label %s back: RoleRequest %s is deployed again", firstLabel, first.Name)
		setClusterLabel(firstLabel, true)
		Eventually(exists(workloadClient, firstNamespace, saNameInManagedCluster, &corev1.ServiceAccount{}),
			timeout, pollingInterval).Should(BeTrue())
		Eventually(exists(workloadClient, roleNamespace, roleName, &rbacv1.Role{}),
			timeout, pollingInterval).Should(BeTrue())
		Eventually(func() bool {
			clusterInfo := getClusterInfo(first.Name)
			return clusterInfo != nil && clusterInfo.Status == libsveltosv1beta1.SveltosStatusProvisioned
		}, timeout, pollingInterval).Should(BeTrue())

		Byf("Deleting RoleRequest %s", first.Name)
		Expect(k8sClient.Delete(context.TODO(), first)).To(Succeed())
		Eventually(exists(workloadClient, firstNamespace, saNameInManagedCluster, &corev1.ServiceAccount{}),
			timeout, pollingInterval).Should(BeFalse())
	})
})
