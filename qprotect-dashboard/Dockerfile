ARG QPROTECT_PQC_IMAGE=qprotect:full-pqc
FROM ${QPROTECT_PQC_IMAGE} AS pqc

FROM python:3.13-slim
WORKDIR /app
COPY --from=pqc /opt/openssl-3.5.9 /opt/openssl-3.5.9
COPY dashboard.py /app/dashboard.py
COPY static /app/static
USER 65532:65532
EXPOSE 8080
CMD ["python", "/app/dashboard.py"]
