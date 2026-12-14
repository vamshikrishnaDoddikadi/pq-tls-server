# This directory contains the Helm chart for deploying PQ-TLS Server on Kubernetes.

Chart version 0.3.0, appVersion 2.3.0. Changes in 0.3.0: a writable copy of
the configuration (init container, `persistence.existingClaim`),
`service.mgmtType` and `mgmtAllow`, the ingress hosts as `[mgmt] origin`,
`serviceAccount.automount` defaults to false, numbers render as integers.

## Prerequisites

- Kubernetes 1.22+
- Helm 3.8+
- Cert-manager (recommended for TLS certificate management)
- A PQ-TLS Server image. The default is `vamshikrishna/pq-tls-server:2.3.0`
  (`image.tag` defaults to the chart's appVersion, 2.3.0). The CI workflow
  can push it to Docker Hub for the tag `v2.3.0` once the repository has the
  `DOCKER_USERNAME` and `DOCKER_PASSWORD` secrets; it has none yet, so the
  image does not exist: build your own in the checkout. For a local cluster, build it
  under the default name and load it into the nodes:

  ```bash
  docker build -t vamshikrishna/pq-tls-server:2.3.0 .
  kind load docker-image vamshikrishna/pq-tls-server:2.3.0   # minikube: minikube image load vamshikrishna/pq-tls-server:2.3.0
  ```

  For another cluster, push the image to a registry its nodes can pull from
  and set `image.repository` (and `image.tag`) to it.

## Quick Start

```bash
# Clone the repo
git clone https://github.com/vamshikrishnaDoddikadi/pq-tls-server.git
cd pq-tls-server

# Optional: create a TLS secret with your certificate (here the test pair
# scripts/gen-certs.sh writes to certs/). Without one (and
# without tls.cert/tls.key) the chart generates a self-signed certificate for
# the Service names (tls.selfSigned, default true; kept across upgrades).
scripts/gen-certs.sh
kubectl create secret tls pq-tls-tls \
  --cert=certs/server.crt \
  --key=certs/server.key

# Install the chart (backends is required: the chart refuses to render
# without it)
helm install pq-tls deploy/helm/pq-tls-server \
  --set 'backends[0].address=my-backend:8080' \
  --set existingTlsSecret=pq-tls-tls

# Or with a values file (for example the Minimal Configuration below, saved
# as my-values.yaml)
helm install pq-tls deploy/helm/pq-tls-server \
  -f my-values.yaml
```

Set `tls.selfSigned=false` to require a real certificate (the chart then
refuses to render without `existingTlsSecret` or `tls.cert`/`tls.key`).

The one-time setup token for the dashboard's first-run wizard is in the pod
log (`kubectl logs deploy/pq-tls-pq-tls-server` for the release `pq-tls`
above). The account is saved in
the pod's writable copy of the configuration (see [Management
port](#management-port)).

## Configuration

See [values.yaml](pq-tls-server/values.yaml) for all configuration options.

### Minimal Configuration

The only required value is at least one backend; the certificate is optional
(see above):

```yaml
backends:
  - address: "my-app:8080"
    weight: 1

# Optional: the certificate from a Kubernetes TLS secret (Quick Start)
existingTlsSecret: pq-tls-tls
```

Instead of a secret, the certificate and key can be given as PEM text in
`tls.cert` and `tls.key`, most simply from the files:
`--set-file tls.cert=certs/server.crt --set-file tls.key=certs/server.key`.

### Production Configuration

```yaml
replicaCount: 3

backends:
  - address: "backend-v1:8080"
    weight: 3
  - address: "backend-v2:8080"
    weight: 1

groups: "X25519MLKEM768:SecP256r1MLKEM768/X25519:P-256"

rateLimit:
  perIp: 50
  burst: 100

acl:
  mode: allowlist
  entries:
    - "10.0.0.0/8"
    - "192.168.0.0/16"

resources:
  limits:
    cpu: 4
    memory: 1Gi
  requests:
    cpu: 1
    memory: 512Mi

autoscaling:
  enabled: true
  minReplicas: 3
  maxReplicas: 20
  targetCPUUtilizationPercentage: 70

serviceMonitor:
  enabled: true
  interval: 30s

ingress:
  enabled: true
  annotations:
    cert-manager.io/cluster-issuer: letsencrypt-prod
  hosts:
    - host: pq-tls.example.com
      paths:
        - path: /
          pathType: Prefix
  tls:
    - secretName: pq-tls-dashboard-tls
      hosts:
        - pq-tls.example.com
```

The ingress exposes the plain-HTTP management dashboard (admin login, setup,
API), not the TLS proxy; the chart refuses an ingress without `tls` unless
`ingress.allowInsecureHttp=true`. The TLS proxy is the Service
`pq-tls-pq-tls-server-tls` (port 8443) for the release `pq-tls` of the Quick
Start: the chart names its resources after the release followed by
`-pq-tls-server`, or after the release alone when its name already contains
`pq-tls-server`.

The chart writes an `origin` line into `[mgmt]` for every ingress host
(`origin = https://pq-tls.example.com` for the values above; `http://` without
`ingress.tls`): the dashboard answers logins and
anonymous API requests only for those names, IP addresses and `localhost`
(`kubectl port-forward` to `localhost` works).

> `service.type` applies to the TLS Service only. The management Service
> (`-mgmt`) uses `service.mgmtType` (default `ClusterIP`), so publishing the
> proxy with `LoadBalancer` or `NodePort` does not publish the plain-HTTP
> dashboard.

### Management port

The management port (9090: dashboard, API, `/health`, `/metrics`) is plain
HTTP. The chart sets `[mgmt] bind = 0.0.0.0` so the probes, the `-mgmt`
Service and the ServiceMonitor reach it. `acl` covers only the TLS port.
`mgmtAllow` (IPs/CIDRs, rendered as `[mgmt] allow`) restricts the management
port, the probes and ServiceMonitor included, so list the node addresses and
the Prometheus pods. Or use a NetworkPolicy (the chart does not ship one).

An init container copies the rendered ConfigMap into the volume `state` at
`/var/lib/pq-tls-server` when it holds no config yet, and the server runs with
that copy (the root file system stays read-only). The setup wizard's admin
account and the UI settings are saved there, and certificates made in the
dashboard go to `/var/lib/pq-tls-server/certs`. With the default emptyDir they
last as long as the pod: a new pod after `helm upgrade`, a rollout or
rescheduling asks for the setup token again. With `persistence.existingClaim`
(a PersistentVolumeClaim you create; ReadWriteOnce means one replica) they
survive new pods, but the chart's configuration is then copied only on the
first start, so later value changes apply after you delete
`pq-tls-server.conf` on the volume.

Dashboard logins and settings changed in the UI are per pod: use one replica
for the dashboard or session affinity.

The ServiceAccount token is not mounted (`serviceAccount.automount: false`);
the server does not use the Kubernetes API. With `serviceAccount.create=false`
the chart renders no ServiceAccount.

### Certificates

The server reloads certificates only on `SIGHUP`. After cert-manager rotates
the Secret, restart the pods:

```bash
kubectl rollout restart deploy/pq-tls-pq-tls-server    # release pq-tls
```

The pod meets the restricted Pod Security Standard (non-root UID 10001,
read-only root file system, all capabilities dropped except
`NET_BIND_SERVICE`, seccomp profile `RuntimeDefault`); a checksum annotation
restarts the pods when the configuration changes.

## Monitoring

The chart exposes Prometheus metrics at `/metrics` on the management port. Enable ServiceMonitor integration with:

```yaml
serviceMonitor:
  enabled: true
  interval: 30s
```

This requires the [Prometheus Operator](https://github.com/prometheus-operator/prometheus-operator) to be installed in the cluster.

## Uninstalling

```bash
helm uninstall pq-tls
```
