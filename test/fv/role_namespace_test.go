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
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	libsveltosv1beta1 "github.com/projectsveltos/libsveltos/api/v1beta1"
)

var _ = Describe("RoleRequest ServiceAccount namespace", func() {
	const (
		namePrefix = "rolerequest-namespace-"
	)

	// createNamespace creates, in the workload cluster, a namespace the tenant admin is allowed to use
	createNamespace := func(workloadClient client.Client) string {
		name := randomString()
		Byf("Create namespace %s in the workload cluster", name)
		Expect(workloadClient.Create(context.TODO(),
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}})).To(Succeed())
		return name
	}

	// createRoleConfigMap creates a ConfigMap, in the management cluster, with a Role in roleNamespace
	createRoleConfigMap := func(roleName, roleNamespace string) *corev1.ConfigMap {
		configMapNs := randomString()
		Expect(k8sClient.Create(context.TODO(),
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: configMapNs}})).To(Succeed())

		configMap := createConfigMapWithPolicy(configMapNs, namePrefix+randomString(),
			fmt.Sprintf(editRoleTemplate, roleName, roleNamespace))
		Expect(k8sClient.Create(context.TODO(), configMap)).To(Succeed())
		return configMap
	}

	serviceAccountExists := func(workloadClient client.Client, namespace, name string) func() bool {
		return func() bool {
			err := workloadClient.Get(context.TODO(), types.NamespacedName{Namespace: namespace, Name: name},
				&corev1.ServiceAccount{})
			if err != nil {
				Expect(apierrors.IsNotFound(err)).To(BeTrue())
				return false
			}
			return true
		}
	}

	// getClusterInfo returns the entry for the workload cluster in RoleRequest Status, nil if there is none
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

	deleteRoleRequest := func(roleRequestName string) {
		Byf("Deleting RoleRequest %s", roleRequestName)
		roleRequest := &libsveltosv1beta1.RoleRequest{}
		Expect(k8sClient.Get(context.TODO(), types.NamespacedName{Name: roleRequestName}, roleRequest)).To(Succeed())
		Expect(k8sClient.Delete(context.TODO(), roleRequest)).To(Succeed())
		Eventually(func() bool {
			err := k8sClient.Get(context.TODO(), types.NamespacedName{Name: roleRequestName}, roleRequest)
			return err != nil && apierrors.IsNotFound(err)
		}, timeout, pollingInterval).Should(BeTrue())
	}

	It("Creates the ServiceAccount in the namespace set in the RoleRequest and moves it when it changes",
		Label("FV", "PULLMODE"), func() {
			workloadClient, err := getKindWorkloadClusterKubeconfig()
			Expect(err).To(BeNil())

			// The namespaces already exist in the workload cluster: Sveltos must use them as they are
			oldNamespace := createNamespace(workloadClient)
			newNamespace := createNamespace(workloadClient)

			saNamespace := randomString()
			saName := randomString()
			saNameInManagedCluster := getServiceAccountNameInManagedCluster(saNamespace, saName)

			roleNamespace := randomString()
			roleName := randomString()
			configMap := createRoleConfigMap(roleName, roleNamespace)

			Byf("Create a RoleRequest for serviceAccount %s/%s asking for namespace %s", saNamespace, saName, oldNamespace)
			roleRequest := getRoleRequest(namePrefix, saNamespace, saName, map[string]string{key: value})
			roleRequest.Spec.ManagedClusterServiceAccountNamespace = oldNamespace
			roleRequest.Spec.RoleRefs = []libsveltosv1beta1.PolicyRef{
				{
					Kind:      string(libsveltosv1beta1.ConfigMapReferencedResourceKind),
					Namespace: configMap.Namespace,
					Name:      configMap.Name,
				},
			}
			Expect(k8sClient.Create(context.TODO(), roleRequest)).To(Succeed())

			Byf("Verifying ServiceAccount is created in namespace %s only", oldNamespace)
			Eventually(serviceAccountExists(workloadClient, oldNamespace, saNameInManagedCluster),
				timeout, pollingInterval).Should(BeTrue())
			Expect(serviceAccountExists(workloadClient, sveltosNamespace, saNameInManagedCluster)()).To(BeFalse())

			Byf("Verifying RoleBinding subject is the ServiceAccount in namespace %s", oldNamespace)
			Eventually(func() string {
				roleBinding := &rbacv1.RoleBinding{}
				err := workloadClient.Get(context.TODO(),
					types.NamespacedName{Namespace: roleNamespace, Name: roleName}, roleBinding)
				if err != nil || len(roleBinding.Subjects) != 1 {
					return ""
				}
				return roleBinding.Subjects[0].Namespace
			}, timeout, pollingInterval).Should(Equal(oldNamespace))

			Byf("Changing the RoleRequest namespace to %s", newNamespace)
			currentRoleRequest := &libsveltosv1beta1.RoleRequest{}
			Expect(k8sClient.Get(context.TODO(), types.NamespacedName{Name: roleRequest.Name}, currentRoleRequest)).To(Succeed())
			currentRoleRequest.Spec.ManagedClusterServiceAccountNamespace = newNamespace
			Expect(k8sClient.Update(context.TODO(), currentRoleRequest)).To(Succeed())

			Byf("Verifying ServiceAccount is moved to namespace %s", newNamespace)
			Eventually(serviceAccountExists(workloadClient, newNamespace, saNameInManagedCluster),
				timeout, pollingInterval).Should(BeTrue())
			Eventually(serviceAccountExists(workloadClient, oldNamespace, saNameInManagedCluster),
				timeout, pollingInterval).Should(BeFalse())

			Byf("Verifying RoleBinding subject is the ServiceAccount in namespace %s", newNamespace)
			Eventually(func() string {
				roleBinding := &rbacv1.RoleBinding{}
				err := workloadClient.Get(context.TODO(),
					types.NamespacedName{Namespace: roleNamespace, Name: roleName}, roleBinding)
				if err != nil || len(roleBinding.Subjects) != 1 {
					return ""
				}
				return roleBinding.Subjects[0].Namespace
			}, timeout, pollingInterval).Should(Equal(newNamespace))

			deleteRoleRequest(roleRequest.Name)

			Byf("Verifying ServiceAccount is removed and the namespace, which Sveltos did not create, is left alone")
			Eventually(serviceAccountExists(workloadClient, newNamespace, saNameInManagedCluster),
				timeout, pollingInterval).Should(BeFalse())
			Expect(workloadClient.Get(context.TODO(), types.NamespacedName{Name: newNamespace},
				&corev1.Namespace{})).To(Succeed())
		})

	It("Reports, for the cluster, a RoleRequest asking a different namespace for a ServiceAccount already in use",
		Label("FV", "PULLMODE"), func() {
			workloadClient, err := getKindWorkloadClusterKubeconfig()
			Expect(err).To(BeNil())

			firstNamespace := createNamespace(workloadClient)
			secondNamespace := createNamespace(workloadClient)

			saNamespace := randomString()
			saName := randomString()
			saNameInManagedCluster := getServiceAccountNameInManagedCluster(saNamespace, saName)

			Byf("Create a RoleRequest for serviceAccount %s/%s asking for namespace %s", saNamespace, saName, firstNamespace)
			first := getRoleRequest(namePrefix, saNamespace, saName, map[string]string{key: value})
			first.Spec.ManagedClusterServiceAccountNamespace = firstNamespace
			Expect(k8sClient.Create(context.TODO(), first)).To(Succeed())

			Byf("Waiting for RoleRequest %s to be provisioned", first.Name)
			Eventually(func() bool {
				clusterInfo := getClusterInfo(first.Name)
				return clusterInfo != nil && clusterInfo.Status == libsveltosv1beta1.SveltosStatusProvisioned
			}, timeout, pollingInterval).Should(BeTrue())

			Byf("Create a second RoleRequest for the same serviceAccount asking for namespace %s", secondNamespace)
			second := getRoleRequest(namePrefix, saNamespace, saName, map[string]string{key: value})
			second.Spec.ManagedClusterServiceAccountNamespace = secondNamespace
			Expect(k8sClient.Create(context.TODO(), second)).To(Succeed())

			Byf("Verifying RoleRequest %s reports the conflict for the cluster", second.Name)
			Eventually(func() bool {
				clusterInfo := getClusterInfo(second.Name)
				return clusterInfo != nil && clusterInfo.Status == libsveltosv1beta1.SveltosStatusFailed &&
					clusterInfo.FailureMessage != nil
			}, timeout, pollingInterval).Should(BeTrue())
			Expect(*getClusterInfo(second.Name).FailureMessage).To(ContainSubstring(first.Name))

			Byf("Verifying only one ServiceAccount exists, in namespace %s", firstNamespace)
			Expect(serviceAccountExists(workloadClient, firstNamespace, saNameInManagedCluster)()).To(BeTrue())
			Expect(serviceAccountExists(workloadClient, secondNamespace, saNameInManagedCluster)()).To(BeFalse())

			deleteRoleRequest(first.Name)

			Byf("Verifying, once the first RoleRequest is gone, the second one is deployed in namespace %s", secondNamespace)
			Eventually(serviceAccountExists(workloadClient, secondNamespace, saNameInManagedCluster),
				timeout, pollingInterval).Should(BeTrue())
			Eventually(func() bool {
				clusterInfo := getClusterInfo(second.Name)
				return clusterInfo != nil && clusterInfo.Status == libsveltosv1beta1.SveltosStatusProvisioned
			}, timeout, pollingInterval).Should(BeTrue())

			deleteRoleRequest(second.Name)
			Eventually(serviceAccountExists(workloadClient, secondNamespace, saNameInManagedCluster),
				timeout, pollingInterval).Should(BeFalse())
		})
})
