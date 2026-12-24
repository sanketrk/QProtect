# QProtect Control and Observation Dashboard

This dashboard is a separate OpenShift workload for controlling the full-PQC
deployment's allowed TLS key-exchange policy and observing handshake results.

The browser cannot reliably report the negotiated TLS key-exchange group. The
dashboard reads Nginx access-log handshake variables (`$ssl_protocol`,
`$ssl_cipher`, and `$ssl_curve`) from QProtect pods instead.

## Controls

- `pqc-hybrid`: `X25519MLKEM768:prime256v1:secp384r1`
- `pqc-only`: `X25519MLKEM768`
- `classical`: `prime256v1:secp384r1`

The dashboard patches the `qprotect-dashboard-config` ConfigMap and triggers
the `qprotect-full-pqc` deployment rollout. Arbitrary nginx configuration is
not accepted.

The observation view reads request, TLS, SNI, upstream, and timing fields from
each QProtect pod's access log. Records are timestamp-sorted across pods;
unreadable pod logs are reported in the page. The browser renders log-derived
values as text.

## Access protection

The dashboard requires HTTP Basic credentials for every page and API endpoint.
POST requests must also include a same-origin `Origin` header. Create the
namespace Secret before applying the Kustomize base; use a unique password and
store the Secret through your cluster's normal secret-management process.

The Route uses re-encrypt TLS, so credentials travel over HTTPS from the
browser through the router to the dashboard pod. Create the
`qprotect-dashboard-tls` Secret with `tls.crt` and `tls.key`, then set the
Route's `destinationCACertificate` to the issuing CA bundle. Do not expose the
Service directly outside the cluster. TLS probes run from the dashboard pod;
the Service Account no longer creates probe Jobs.

## Deployment

The gated container publish workflow now publishes the dashboard image for
`linux/amd64` and `linux/arm64` after its validation job and the QProtect image
matrix succeed. Resolve that published image tag to its registry digest and
replace `registry.example.invalid/qprotect-dashboard@sha256:CHANGE_ME` in
`deploy/openshift/qprotect-dashboard.yaml` before applying the Kustomize base:

```sh
kubectl create namespace qprotect
kubectl -n qprotect create secret generic qprotect-dashboard-auth \
  --from-literal=username='operator' \
  --from-literal=password='<choose-a-unique-password>'
kubectl -n qprotect create secret tls qprotect-dashboard-tls \
  --cert=dashboard-tls.crt --key=dashboard-tls.key
kubectl apply -k deploy/openshift
```

The Kustomize base generates `qprotect-dashboard-config` from
`deploy/openshift/qprotect-full-pqc-nginx.conf`, the same NGINX config copied
into the full-PQC image. The NGINX deployment also needs the
`qprotect-internal-ca` Secret containing `ca.crt` for verified upstream TLS.

The Kustomize base puts both workloads and the dashboard Role in a dedicated
`qprotect` namespace. Create that namespace before its Secrets. In OpenShift,
the dashboard ServiceAccount is read-only: it can inspect the named QProtect
ConfigMap and Deployment and read pod logs only inside this namespace. Policy
changes must go through the deployment workflow. Local mode keeps its in-memory
profile selector for demonstrations.

The dashboard is exposed as a ClusterIP Service and an OpenShift re-encrypt
Route. The route is protected by the dashboard's required Basic credentials.
