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

package controllers_test

import (
	"context"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/projectsveltos/access-manager/controllers"
	libsveltosv1beta1 "github.com/projectsveltos/libsveltos/api/v1beta1"
)

const (
	cokeNamespace  = "coke"
	pepsiNamespace = "pepsi"
)

var _ = Describe("ServiceAccount namespace registry", func() {
	var (
		cluster1                *corev1.ObjectReference
		cluster2                *corev1.ObjectReference
		serviceAccountNamespace string
		serviceAccountName      string
	)

	BeforeEach(func() {
		cluster1 = newSveltosClusterRef()
		cluster2 = newSveltosClusterRef()
		serviceAccountNamespace = randomString()
		serviceAccountName = randomString()
	})

	// newRoleRequestForNamespace returns a RoleRequest for the tenant admin used by the test,
	// asking for ServiceAccount namespace managedClusterNamespace (empty: Sveltos namespace)
	newRoleRequestForNamespace := func(managedClusterNamespace string) *libsveltosv1beta1.RoleRequest {
		roleRequest := getRoleRequest(nil, nil, serviceAccountNamespace, serviceAccountName)
		roleRequest.Spec.ManagedClusterServiceAccountNamespace = managedClusterNamespace
		return roleRequest
	}

	It("first RoleRequest registering a cluster decides the ServiceAccount namespace", func() {
		registry := controllers.NewServiceAccountNamespaceRegistry()

		first := newRoleRequestForNamespace(cokeNamespace)
		second := newRoleRequestForNamespace(pepsiNamespace)

		Expect(controllers.RegisterServiceAccountNamespace(registry, cluster1, first)).To(Succeed())

		err := controllers.RegisterServiceAccountNamespace(registry, cluster1, second)
		Expect(err).ToNot(BeNil())
		// the message names who holds the namespace, so admin knows what to fix
		Expect(err.Error()).To(ContainSubstring(first.Name))
		Expect(err.Error()).To(ContainSubstring(cokeNamespace))

		Expect(controllers.IsServiceAccountNamespaceRegistered(registry, cluster1, first)).To(BeTrue())
		Expect(controllers.IsServiceAccountNamespaceRegistered(registry, cluster1, second)).To(BeFalse())
	})

	It("RoleRequests asking for the same namespace share the ServiceAccount", func() {
		registry := controllers.NewServiceAccountNamespaceRegistry()

		first := newRoleRequestForNamespace(cokeNamespace)
		second := newRoleRequestForNamespace(cokeNamespace)

		Expect(controllers.RegisterServiceAccountNamespace(registry, cluster1, first)).To(Succeed())
		Expect(controllers.RegisterServiceAccountNamespace(registry, cluster1, second)).To(Succeed())
		Expect(controllers.IsServiceAccountNamespaceRegistered(registry, cluster1, second)).To(BeTrue())
	})

	It("not setting the namespace means the Sveltos namespace", func() {
		registry := controllers.NewServiceAccountNamespaceRegistry()

		defaultNamespace := newRoleRequestForNamespace("")
		explicitSveltosNamespace := newRoleRequestForNamespace(controllers.GetSveltosNamespace())
		other := newRoleRequestForNamespace(cokeNamespace)

		Expect(controllers.RegisterServiceAccountNamespace(registry, cluster1, defaultNamespace)).To(Succeed())
		Expect(controllers.RegisterServiceAccountNamespace(registry, cluster1, explicitSveltosNamespace)).To(Succeed())
		Expect(controllers.RegisterServiceAccountNamespace(registry, cluster1, other)).ToNot(Succeed())
	})

	It("a conflict in one cluster does not affect another cluster", func() {
		registry := controllers.NewServiceAccountNamespaceRegistry()

		coke := newRoleRequestForNamespace(cokeNamespace)
		pepsi := newRoleRequestForNamespace(pepsiNamespace)

		Expect(controllers.RegisterServiceAccountNamespace(registry, cluster1, coke)).To(Succeed())
		Expect(controllers.RegisterServiceAccountNamespace(registry, cluster1, pepsi)).ToNot(Succeed())

		// pepsi is fine in a cluster coke does not use
		Expect(controllers.RegisterServiceAccountNamespace(registry, cluster2, pepsi)).To(Succeed())
	})

	It("different tenant admins can use different namespaces in the same cluster", func() {
		registry := controllers.NewServiceAccountNamespaceRegistry()

		tenant1 := newRoleRequestForNamespace("foo")
		tenant2 := getRoleRequest(nil, nil, randomString(), randomString())
		tenant2.Spec.ManagedClusterServiceAccountNamespace = "bar"

		Expect(controllers.RegisterServiceAccountNamespace(registry, cluster1, tenant1)).To(Succeed())
		Expect(controllers.RegisterServiceAccountNamespace(registry, cluster1, tenant2)).To(Succeed())
	})

	It("the only RoleRequest using a ServiceAccount can change its namespace", func() {
		registry := controllers.NewServiceAccountNamespaceRegistry()

		roleRequest := newRoleRequestForNamespace(cokeNamespace)
		Expect(controllers.RegisterServiceAccountNamespace(registry, cluster1, roleRequest)).To(Succeed())

		roleRequest.Spec.ManagedClusterServiceAccountNamespace = pepsiNamespace
		Expect(controllers.RegisterServiceAccountNamespace(registry, cluster1, roleRequest)).To(Succeed())
		Expect(controllers.IsServiceAccountNamespaceRegistered(registry, cluster1, roleRequest)).To(BeTrue())

		// namespace is now pepsi for everybody
		Expect(controllers.RegisterServiceAccountNamespace(registry, cluster1, newRoleRequestForNamespace(cokeNamespace))).ToNot(Succeed())
	})

	It("a RoleRequest sharing the ServiceAccount cannot change its namespace", func() {
		registry := controllers.NewServiceAccountNamespaceRegistry()

		first := newRoleRequestForNamespace(cokeNamespace)
		second := newRoleRequestForNamespace(cokeNamespace)
		Expect(controllers.RegisterServiceAccountNamespace(registry, cluster1, first)).To(Succeed())
		Expect(controllers.RegisterServiceAccountNamespace(registry, cluster1, second)).To(Succeed())

		second.Spec.ManagedClusterServiceAccountNamespace = pepsiNamespace
		Expect(controllers.RegisterServiceAccountNamespace(registry, cluster1, second)).ToNot(Succeed())
		// what second has deployed is still in coke
		Expect(controllers.IsServiceAccountNamespaceRegistered(registry, cluster1, second)).To(BeFalse())
	})

	It("releasing the last RoleRequest frees the namespace", func() {
		registry := controllers.NewServiceAccountNamespaceRegistry()

		first := newRoleRequestForNamespace(cokeNamespace)
		second := newRoleRequestForNamespace(cokeNamespace)
		other := newRoleRequestForNamespace(pepsiNamespace)
		Expect(controllers.RegisterServiceAccountNamespace(registry, cluster1, first)).To(Succeed())
		Expect(controllers.RegisterServiceAccountNamespace(registry, cluster1, second)).To(Succeed())

		controllers.ReleaseServiceAccountNamespace(registry, cluster1, first.Name)
		// second still holds coke
		Expect(controllers.RegisterServiceAccountNamespace(registry, cluster1, other)).ToNot(Succeed())

		controllers.ReleaseServiceAccountNamespace(registry, cluster1, second.Name)
		Expect(controllers.RegisterServiceAccountNamespace(registry, cluster1, other)).To(Succeed())
	})

	It("release only affects the cluster it is called for", func() {
		registry := controllers.NewServiceAccountNamespaceRegistry()

		roleRequest := newRoleRequestForNamespace(cokeNamespace)
		Expect(controllers.RegisterServiceAccountNamespace(registry, cluster1, roleRequest)).To(Succeed())
		Expect(controllers.RegisterServiceAccountNamespace(registry, cluster2, roleRequest)).To(Succeed())

		controllers.ReleaseServiceAccountNamespace(registry, cluster1, roleRequest.Name)
		Expect(controllers.IsServiceAccountNamespaceRegistered(registry, cluster1, roleRequest)).To(BeFalse())
		Expect(controllers.IsServiceAccountNamespaceRegistered(registry, cluster2, roleRequest)).To(BeTrue())
	})

	Context("rebuilding the registry when access-manager restarts", func() {
		// withClusterInfo adds an entry to roleRequest status, for cluster, with status
		withClusterInfo := func(roleRequest *libsveltosv1beta1.RoleRequest, cluster *corev1.ObjectReference,
			status libsveltosv1beta1.SveltosFeatureStatus, age time.Duration) *libsveltosv1beta1.RoleRequest {

			roleRequest.CreationTimestamp = metav1.NewTime(time.Now().Add(-age))
			roleRequest.Status.ClusterInfo = append(roleRequest.Status.ClusterInfo,
				libsveltosv1beta1.ClusterInfo{Cluster: *cluster, Status: status})
			return roleRequest
		}

		It("a RoleRequest already deployed keeps its namespace, even if a conflicting RoleRequest is older", func() {
			// older asked for pepsi but lost the conflict: it is Failed in the cluster.
			older := withClusterInfo(newRoleRequestForNamespace(pepsiNamespace), cluster1,
				libsveltosv1beta1.SveltosStatusFailed, 2*time.Hour)
			deployed := withClusterInfo(newRoleRequestForNamespace(cokeNamespace), cluster1,
				libsveltosv1beta1.SveltosStatusProvisioned, time.Hour)

			c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(older, deployed).Build()
			registry := controllers.NewServiceAccountNamespaceRegistry()
			Expect(controllers.RebuildServiceAccountNamespaces(registry, context.TODO(), c)).To(Succeed())

			Expect(controllers.IsServiceAccountNamespaceRegistered(registry, cluster1, deployed)).To(BeTrue())
			Expect(controllers.IsServiceAccountNamespaceRegistered(registry, cluster1, older)).To(BeFalse())
		})

		It("a RoleRequest being deployed holds the namespace", func() {
			deploying := withClusterInfo(newRoleRequestForNamespace(cokeNamespace), cluster1,
				libsveltosv1beta1.SveltosStatusProvisioning, time.Hour)
			older := withClusterInfo(newRoleRequestForNamespace(pepsiNamespace), cluster1,
				libsveltosv1beta1.SveltosStatusFailed, 2*time.Hour)

			c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(deploying, older).Build()
			registry := controllers.NewServiceAccountNamespaceRegistry()
			Expect(controllers.RebuildServiceAccountNamespaces(registry, context.TODO(), c)).To(Succeed())

			Expect(controllers.IsServiceAccountNamespaceRegistered(registry, cluster1, deploying)).To(BeTrue())
		})

		It("when none is deployed the oldest RoleRequest decides", func() {
			older := withClusterInfo(newRoleRequestForNamespace(pepsiNamespace), cluster1, "", 2*time.Hour)
			newer := withClusterInfo(newRoleRequestForNamespace(cokeNamespace), cluster1, "", time.Hour)

			c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(newer, older).Build()
			registry := controllers.NewServiceAccountNamespaceRegistry()
			Expect(controllers.RebuildServiceAccountNamespaces(registry, context.TODO(), c)).To(Succeed())

			Expect(controllers.IsServiceAccountNamespaceRegistered(registry, cluster1, older)).To(BeTrue())
			Expect(controllers.IsServiceAccountNamespaceRegistered(registry, cluster1, newer)).To(BeFalse())
		})

		It("a RoleRequest can be the manager in one cluster and in conflict in another", func() {
			// roleRequest is deployed in cluster1, but in cluster2 another RoleRequest holds a different namespace
			roleRequest := withClusterInfo(newRoleRequestForNamespace(cokeNamespace), cluster1,
				libsveltosv1beta1.SveltosStatusProvisioned, time.Hour)
			roleRequest = withClusterInfo(roleRequest, cluster2, libsveltosv1beta1.SveltosStatusFailed, time.Hour)
			holder := withClusterInfo(newRoleRequestForNamespace(pepsiNamespace), cluster2,
				libsveltosv1beta1.SveltosStatusProvisioned, 2*time.Hour)

			c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(roleRequest, holder).Build()
			registry := controllers.NewServiceAccountNamespaceRegistry()
			Expect(controllers.RebuildServiceAccountNamespaces(registry, context.TODO(), c)).To(Succeed())

			Expect(controllers.IsServiceAccountNamespaceRegistered(registry, cluster1, roleRequest)).To(BeTrue())
			Expect(controllers.IsServiceAccountNamespaceRegistered(registry, cluster2, roleRequest)).To(BeFalse())
			Expect(controllers.IsServiceAccountNamespaceRegistered(registry, cluster2, holder)).To(BeTrue())
		})
	})
})

func newSveltosClusterRef() *corev1.ObjectReference {
	return &corev1.ObjectReference{
		Namespace: randomString(), Name: randomString(),
		Kind: libsveltosv1beta1.SveltosClusterKind, APIVersion: libsveltosv1beta1.GroupVersion.String(),
	}
}
