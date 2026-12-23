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

## Deployment

Build and push the dashboard image, then replace
`registry.example.invalid/qprotect-dashboard:CHANGE_ME` in
`qprotect-dashboard.yaml` and apply:

```sh
kubectl apply -f openshift-full-pqc.yaml
kubectl apply -f qprotect-dashboard.yaml
```

The dashboard is exposed as a ClusterIP Service and an OpenShift edge Route.
The included manifest has no application authentication. Keep it
ClusterIP/port-forward only unless an authenticated Route/proxy is added.
