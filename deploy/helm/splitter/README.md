# Splitter Helm chart

Installs Splitter as a Kubernetes ingress: `<service>.<namespace>.<baseDomain>` -> every Service in the cluster.

```bash
helm install splitter ./deploy/helm/splitter -n splitter-system --create-namespace \
  --set baseDomain=apps.example.com
```

Three modes (`mode`):

| | `cluster` (default) | `single` | `ha` |
|---|---|---|---|
| Pods | `replicaCount`, or one per node with `kind: DaemonSet`; no volume | 1, `Recreate`, PVC | `replicaCount` (HPA 2-10), `RollingUpdate`, PDB |
| Mappings | yes, each with its own Service | in-cluster only | no |
| Dashboard | yes | yes (`kubectl port-forward svc/<release>-splitter-ui 8088`) | no |
| Policy | edited in the UI | edited in the UI (Ingress page) | `namespaces` / `accessLists` in values -> ConfigMap (pods roll on change) |

HA example (`values-ha.yaml`):

```yaml
mode: ha
baseDomain: apps.example.com
accessLists:
  office: ["203.0.113.0/24"]
namespaces:
  shop:    {expose: true}
  private: {expose: true, access_list: office, rate_rps: 50}
  staging: {expose: false}
service:
  annotations: {metallb.io/loadBalancerIPs: 192.168.11.240}
```

`helm upgrade --install splitter ./deploy/helm/splitter -n splitter-system -f values-ha.yaml`

Notes
- A LoadBalancer provider (MetalLB or a cloud) must exist; `metallb.createPool=true` also creates an address pool.
- Upgrading a `single` install: set `mode: single`. To move to `cluster`, download a backup first and restore it afterwards.
- `mode: cluster` may read Secrets in its namespace (its state is one), so give it a namespace of its own.
- `helm uninstall` keeps the cluster state (Secrets `<release>-state-*`); reinstalling picks it up again.
- `externalTrafficPolicy: Local` (default for LoadBalancer and DaemonSet) keeps the client IP for access lists and rate limits.
- The PVC is kept on `helm uninstall` (it holds users and settings); delete it by hand to wipe.
- See `values.yaml` for every option.
