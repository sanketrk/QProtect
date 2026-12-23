FROM python:3.13-slim
WORKDIR /app
COPY dashboard.py /app/dashboard.py
COPY static /app/static
USER 65532:65532
EXPOSE 8080
CMD ["python", "/app/dashboard.py"]
