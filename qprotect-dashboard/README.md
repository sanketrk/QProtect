# QProtect Control and Observation Dashboard

This dashboard is a separate, read-only OpenShift workload for observing the
full-PQC deployment's active TLS key-exchange policy and handshake results.

The browser cannot reliably report the negotiated TLS key-exchange group. The
dashboard reads Nginx access-log handshake variables (`$ssl_protocol`,
`$ssl_cipher`, and `$ssl_curve`) from QProtect pods instead.

## Controls

- `pqc-hybrid`: `X25519MLKEM768:prime256v1:secp384r1`
- `pqc-only`: `X25519MLKEM768`
- `classical`: `prime256v1:secp384r1`

In OpenShift, the dashboard cannot change policy. Policy changes go through
the deployment workflow, which updates the ConfigMap and rolls out QProtect.
The local demo mode has an in-memory policy selector; it does not change a
cluster deployment. Arbitrary NGINX configuration is not accepted.

The observation view reads request, TLS, SNI, upstream, and timing fields from
each QProtect pod's access log. Records are timestamp-sorted across pods;
unreadable pod logs are reported in the page. The browser renders log-derived
values as text.

## Access protection

The OpenShift dashboard requires HTTP Basic credentials for every page and API
endpoint. POST requests must also include a same-origin `Origin` header.
Create the namespace Secret before applying the Kustomize base; use a unique
password and store the Secret through your cluster's normal secret-management
process. Local demo mode skips dashboard authentication and should stay bound
to loopback.

The Route uses re-encrypt TLS, so credentials travel over HTTPS from the
browser through the router to the dashboard pod. Create the
`qprotect-dashboard-tls` Secret with `tls.crt` and `tls.key`, then set the
Route's `destinationCACertificate` to the issuing CA bundle. Do not expose the
Service directly outside the cluster. TLS probes run from the dashboard pod;
the Service Account no longer creates probe Jobs.

## Deployment

The gated container publish workflow now publishes the QProtect, LoginApp, and
dashboard images for `linux/amd64` and `linux/arm64` after validation succeeds.
Resolve each published image tag to its registry digest and replace the image
references in `deploy/openshift/openshift-full-pqc.yaml`,
`deploy/openshift/login-app.yaml`, and `deploy/openshift/qprotect-dashboard.yaml`
before applying the Kustomize base:

```sh
kubectl create namespace qprotect
kubectl -n qprotect create secret generic qprotect-dashboard-auth \
  --from-literal=username='operator' \
  --from-literal=password='<choose-a-unique-password>'
kubectl -n qprotect create secret tls qprotect-dashboard-tls \
  --cert=dashboard-tls.crt --key=dashboard-tls.key
# Create qprotect-login-auth with your private username and bcrypt hash.
kubectl -n qprotect create secret generic qprotect-login-auth \
  --from-literal=username='<private-login-name>' \
  --from-literal=passwordBcrypt="$DEMO_PASSWORD_BCRYPT"
# Create qprotect-login-tls from the PKCS#12 keystore generated for DNS:login-app.
kubectl -n qprotect create secret generic qprotect-login-tls \
  --from-file=tls.p12=internal-tls/login-app/tls.p12 \
  --from-literal=keyStorePassword="$QPROTECT_LOCAL_TLS_PASSWORD"
# Create qprotect-classical, qprotect-mldsa44, qprotect-mldsa65,
# qprotect-internal-ca, and qprotect-probe-ca from the deployment PKI.
kubectl -n qprotect apply -f deploy/openshift/openshift-secrets.example.yaml
# Create qprotect-login-signing from the generated ML-DSA-65 key pair:
kubectl -n qprotect create secret generic qprotect-login-signing \
  --from-file=private-key=session-signing-keys/login-session-65/ml_dsa_65.key \
  --from-file=public-key=session-signing-keys/login-session-65/ml_dsa_65.pub
kubectl apply -k deploy/openshift
```

Apply the PKI Secret templates in `deploy/openshift/openshift-secrets.example.yaml`
after replacing their placeholders. The Kustomize base includes the LoginApp
Deployment and Service, and sets
QProtect's verified upstream to `login-app:8443`. The LoginApp certificate in
`qprotect-login-tls` must contain a keystore whose certificate has
`DNS:login-app`; `qprotect-internal-ca` must trust its issuer.

The Kustomize base generates `qprotect-dashboard-config` from
`deploy/openshift/qprotect-full-pqc-nginx.conf`, the same NGINX config copied
into the full-PQC image. The NGINX deployment also needs the
`qprotect-internal-ca` Secret containing `ca.crt` for verified upstream TLS.
The dashboard probe requires `qprotect-probe-ca` with the issuer CA for all
three frontend certificates, and verifies certificate chains and hostnames.
Secret files containing private keys use mode `0440`. The manifests leave UID
selection to OpenShift's namespace SCC and rely on OpenShift's standard root
supplemental group, so the random non-root UID can read the group-only files.

The Kustomize NetworkPolicies default-deny ingress in `qprotect`, allow the
OpenShift ingress controllers to reach QProtect and the dashboard, allow the
dashboard probe to reach QProtect, and allow only QProtect to reach LoginApp.
They do not isolate egress, so the dashboard can still reach the Kubernetes API
and cluster DNS. The observation API returns parsed records rather than raw pod
log lines.

The Kustomize base puts both workloads and the dashboard Role in a dedicated
`qprotect` namespace. Create that namespace before its Secrets. In OpenShift,
the dashboard ServiceAccount is read-only: it can inspect the named QProtect
ConfigMap and Deployment and read pod logs in this namespace. Kubernetes RBAC
cannot scope `pods/log` by pod label, so keep this deployment in a dedicated
namespace and grant no other workloads access to sensitive logs. The API
returns parsed observations rather than raw log lines. Policy changes must go
through the deployment workflow. Local mode keeps its in-memory profile
selector for demonstrations.

The dashboard is exposed as a ClusterIP Service and an OpenShift re-encrypt
Route. Missing Basic credentials do not consume the bad-password budget, and a
correct password remains accepted after bad attempts. The server caps worker
threads and applies a request read timeout. The failure counter still uses the
peer address seen by the pod, which may be shared by clients behind a router.
