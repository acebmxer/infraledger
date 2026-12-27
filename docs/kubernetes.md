# Kubernetes

InfraLedger reads the nodes of a Kubernetes cluster and what runs on it. It only reads, and it
never asks for secrets or config maps.

Tested with K3s 1.34, on one node. Not yet tried on other kinds of cluster.

## 1. Make a token that may only list

The built-in role `view` cannot list nodes, so this makes a role with only what is needed. Save
it as `infraledger.yaml`:

```yaml
apiVersion: v1
kind: ServiceAccount
metadata:
  name: infraledger
  namespace: kube-system
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: infraledger
rules:
  - apiGroups: [""]
    resources: [nodes, pods, services, persistentvolumes]
    verbs: [list]
  - apiGroups: [apps]
    resources: [deployments, statefulsets, daemonsets]
    verbs: [list]
  - apiGroups: [batch]
    resources: [cronjobs]
    verbs: [list]
  - apiGroups: [networking.k8s.io]
    resources: [ingresses]
    verbs: [list]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: infraledger
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: infraledger
subjects:
  - kind: ServiceAccount
    name: infraledger
    namespace: kube-system
---
apiVersion: v1
kind: Secret
metadata:
  name: infraledger-token
  namespace: kube-system
  annotations:
    kubernetes.io/service-account.name: infraledger
type: kubernetes.io/service-account-token
```

Then, where `kubectl` works:

```bash
kubectl apply -f infraledger.yaml
kubectl -n kube-system get secret infraledger-token -o jsonpath='{.data.token}' | base64 -d
```

The second command shows the token. It does not expire. To take it back, delete the secret.

## 2. Add it to InfraLedger

As an admin:

1. **Stored logins > Add a login**, kind **API token or key**, and paste the token.
2. **Sources > Add a source > Kubernetes**, with the address of the API server and that login.
   `kubectl cluster-info` shows the address, usually with `:6443` at the end.
3. The next page shows the certificate. Compare its fingerprint with what this shows on a node
   that runs the API server, then trust it. The token is not sent before that:

   ```bash
   openssl s_client -connect 127.0.0.1:6443 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256
   ```

4. Choose **Sync now**, or wait: the first sync starts by itself.

## What it shows

- **Nodes**, each an asset of its own: system, memory, address, role in the cluster, version, and
  the pods on it.
- **What runs on it**, under [Containers](containers.md): deployments, stateful sets, daemon sets and
  cron jobs, each with a page and a history of its own. They have their images, their namespace, how
  many are ready, and where a service or ingress makes them reachable. Single pods are not recorded,
  because they come and go by themselves.

## Nodes that are virtual machines

Kubernetes does not say whether a node is a computer or a virtual machine. A node that
InfraLedger already knows as a virtual machine becomes part of that one. Any other is
recorded as a physical device. So add the hypervisor first, such as
[Xen Orchestra](xen-orchestra.md), [Proxmox VE](proxmox.md) or [VMware](vmware.md), or the node
itself over [SSH](ssh.md).

## When something disappears

**Nodes** that are no longer listed are shown as missing, and
[retired after 15 days](devices.md#when-something-disappears). The source has a setting for
another number of days. A small one is useful for a cluster that adds and removes nodes by itself.

**What runs on it** is [retired at the next complete reading](containers.md#when-one-is-gone).
