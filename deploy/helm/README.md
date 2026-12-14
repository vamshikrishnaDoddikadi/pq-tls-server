# This directory contains the Helm chart for deploying PQ-TLS Server on Kubernetes.

## Prerequisites

- Kubernetes 1.22+
- Helm 3.8+
- Cert-manager (recommended for TLS certificate management)
- A PQ-TLS Server image. The default is `vamshikrishna/pq-tls-server:<appVersion>`
  (2.3.0), which CI publishes for `v<version>` tags; until that tag is pushed it
  does not exist, so build and push your own:

  ```bash
  docker build -t REG/pq-tls-server:TAG . && docker push REG/pq-tls-server:TAG
  # then add: --set image.repository=REG/pq-tls-server --set image.tag=TAG
  ```

## Quick Start

```bash
# Clone the repo
git clone https://github.com/vamshikrishnaDoddikadi/pq-tls-server.git
cd pq-tls-server/deploy/helm

# Optional: create a TLS secret with your certificate. Without one (and
# without tls.cert/tls.key) the chart generates a self-signed certificate for
# the Service names (tls.selfSigned, default true; kept across upgrades).
kubectl create secret tls pq-tls-tls \
  --cert=/path/to/tls.crt \
  --key=/path/to/tls.key

# Install the chart (backends is required: the chart refuses to render
# without it)
helm install pq-tls pq-tls-server \
  --set backends[0].address=my-backend:8080 \
  --set existingTlsSecret=pq-tls-tls

# Or with a custom values file
helm install pq-tls pq-tls-server \
  -f my-values.yaml
```

Set `tls.selfSigned=false` to require a real certificate (the chart then
refuses to render without `existingTlsSecret` or `tls.cert`/`tls.key`).

The one-time setup token for the dashboard's first-run wizard is in the pod
log (`kubectl logs deploy/<release>-pq-tls-server`).

## Configuration

See [values.yaml](pq-tls-server/values.yaml) for all configuration options.

### Minimal Configuration

The only required value is at least one backend; the certificate is optional
(see above):

```yaml
backends:
  - address: "my-app:8080"
    weight: 1

# Provide either inline certs:
tls:
  cert: |
    -----BEGIN CERTIFICATE-----
    ...
  key: |
    -----BEGIN PRIVATE KEY-----
    ...

# Or reference an existing Kubernetes TLS secret:
existingTlsSecret: my-tls-secret
```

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
`ingress.allowInsecureHttp=true`. The TLS proxy is the `<release>-pq-tls-server-tls`
Service (port 8443; `<release>-pq-tls-server` is the chart's full name unless
the release name already contains `pq-tls-server`).

> `service.type` applies to both Services, the TLS one and the management one
> (`-mgmt`). Setting it to `LoadBalancer` or `NodePort` to publish the proxy
> also publishes the plain-HTTP dashboard; keep `ClusterIP` and publish the
> proxy another way, or block the management port with a NetworkPolicy.

### Management port

The management port (9090: dashboard, API, `/health`, `/metrics`) is plain
HTTP. The chart sets `[mgmt] bind = 0.0.0.0` so the probes, the `-mgmt`
Service and the ServiceMonitor reach it. `acl` covers only the TLS port, and
the chart has no value for `[mgmt] allow`, so restrict the management port
with a NetworkPolicy (the chart does not ship one).

Dashboard logins and settings changed in the UI are per pod: use one replica
for the dashboard or session affinity. The configuration is a read-only
ConfigMap, so an admin account created in the setup wizard and settings saved
in the UI do not survive a pod restart; put `admin_user` / `admin_pass_hash`
into the configuration yourself if you need a lasting account (the chart has
no value for them).

### Certificates

The server reloads certificates only on `SIGHUP`. After cert-manager rotates
the Secret, restart the pods:

```bash
kubectl rollout restart deploy/<release>-pq-tls-server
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
