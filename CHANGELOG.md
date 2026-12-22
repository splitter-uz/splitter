# Changelog

## 0.4.0 — One service, any scale
- **Cluster mode** (`SPLITTER_CLUSTER=swarm|kubernetes`): one Splitter service with any number of equal replicas. Leader election and shared state use the orchestrator's own store (encrypted Docker configs / Kubernetes Secrets); no volume. `deploy/swarm/splitter.yml`, `deploy/kubernetes/splitter.yaml`, Helm `mode: cluster`.
- **Expose per mapping**: internal / node port / load balancer. Kubernetes gets one Service per mapping; on Swarm the port is published when a mapping is created and closed when it is deleted.
- Restoring a single-host backup into a cluster converts the bind addresses and applies the mappings.
- **Helm, breaking:** the default `mode` is now `cluster`; set `mode: single` to keep an existing single install. `service.externalTrafficPolicy` is `Cluster` for NodePort unless set.
- Fixes: Swarm auto-attach tried to join Docker's predefined `host` network and broke the service; a failed reload left the bad config behind; long ingress host names could make nginx reject the config; concurrent config changes could trip over each other.

## 0.3.1 — Helm chart
- **Helm chart** `deploy/helm/splitter` for the Kubernetes ingress. `mode: single` (dashboard + PVC) or `mode: ha` (stateless replicas, ConfigMap policy from values, HPA, PDB, checksum rollout). Optional MetalLB pool, `externalTrafficPolicy: Local`, PVC kept on uninstall.
- README: full Helm section (install, values table, HA example, operations).

## 0.3.0 — Cluster ingress
- **Cluster ingress for Kubernetes and Docker Swarm.** Splitter listens on `:80` and routes `<service>.<namespace>.<domain>` to every discovered service (Swarm: stack = namespace). Namespace policy (expose on/off/inherit, access list, rate limit), per-service overrides via `splitter.expose|host|path|port|access-list` labels/annotations, a new **Ingress** page, MetalLB-ready manifests. One generated nginx file, validated with `nginx -t` and rolled back on failure.
- **Scalable HA mode** (`SPLITTER_INGRESS_ONLY=1`): stateless replicas, declarative config (ConfigMap / Docker config), invalid edits keep the last good settings, a replica that never saw a valid config stays un-ready. Verified under load with zero failed requests while scaling, rolling and editing config.
- **API keys** (`X-API-Key` / `Authorization: Bearer`) with Swagger *Authorize*; **`0.0.0.0` bind** for mappings and forward proxies.
- The standalone Docker page is gone; Docker containers/services are picked in the mapping form and Docker-backed mappings show in Map.
- Fixes: hosts with only sub-path routes answer `404` on `/` (not nginx's welcome page); pod rollouts no longer drop requests; disabling ingress keeps `/healthz`; on a host-networked Splitter, Swarm services are reached through the routing mesh.

## 0.2.0
Snippets page, path & method routing, custom error pages, log rotation and time-range search, `stub_status` monitoring, nmap port scanner.

## 0.1.0
Initial release: Stream (L4) and Reverse Proxy (L7), WAF, Docker backends, failover, SSL, firewall.
