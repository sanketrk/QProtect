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

The Route uses edge TLS, so credentials travel to the cluster over HTTPS. Do
not expose the Service directly outside the cluster. The dashboard Service
Account may create probe Jobs in its namespace; those Jobs use the configured
`QPROTECT_PROBE_IMAGE` image (default `registry.example.invalid/...` must be
replaced with a reachable image).

## Deployment

Build and push the dashboard image, then replace
`registry.example.invalid/qprotect-dashboard:CHANGE_ME` in
`deploy/openshift/qprotect-dashboard.yaml` and apply the Kustomize base:

```sh
kubectl create secret generic qprotect-dashboard-auth \
  --from-literal=username='operator' \
  --from-literal=password='<choose-a-unique-password>'
kubectl apply -k deploy/openshift
```

The Kustomize base generates `qprotect-dashboard-config` from
`deploy/openshift/qprotect-full-pqc-nginx.conf`, the same NGINX config copied
into the full-PQC image. The NGINX deployment also needs the
`qprotect-internal-ca` Secret containing `ca.crt` for verified upstream TLS.

The dashboard is exposed as a ClusterIP Service and an OpenShift edge Route.
The route is protected by the dashboard's required Basic credentials.
