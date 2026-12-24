ARG QPROTECT_PQC_IMAGE=qprotect:full-pqc
FROM ${QPROTECT_PQC_IMAGE} AS pqc

FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
WORKDIR /app
COPY --from=pqc /opt/openssl-3.5.9 /opt/openssl-3.5.9
COPY dashboard.py /app/dashboard.py
COPY static /app/static
USER 65532:65532
EXPOSE 8080
CMD ["python", "/app/dashboard.py"]
