# Support

## Before asking

- Check the README and existing issues.
- Include QProtect image/tag or commit, host/container OS, Docker version,
  and relevant configuration with secrets removed.
- Include reproducible steps and expected versus actual behavior.

## What is supported

The repository currently provides an OpenResty reverse-proxy baseline and a
Docker Compose demo. It does not yet claim validated PQC TLS support.

## PQC questions

PQC reports should include the runtime, OpenSSL/provider versions, algorithms,
certificate format, client implementation, and negotiation/reproduction logs.
Do not represent "configuration accepted" as "PQC interoperability proven."

## Security

Suspected vulnerabilities must follow [SECURITY.md](./SECURITY.md), not public
issues.
