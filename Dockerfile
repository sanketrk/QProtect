# syntax=docker/dockerfile:1

ARG UBI_BUILDER=registry.access.redhat.com/ubi9/ubi@sha256:dec374e05cc13ebbc0975c9f521f3db6942d27f8ccdf06b180160490eef8bdbc
ARG UBI_RUNTIME=registry.access.redhat.com/ubi9/ubi-minimal@sha256:34880b64c07f28f64d95737f82f891516de9a3b43583f39970f7bf8e4cfa48b7

FROM ${UBI_BUILDER} AS builder
ARG OPENSSL_SHA256=603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a
ARG OPENRESTY_SHA256=74f076f7e364b2a99a6c5f9bb531c27610c78985abe956b442b192a2295f7548
ARG OPENSSL_VERSION=3.5.9
ARG OPENRESTY_VERSION=1.27.1.2
ARG QPROTECT_BUILD_PROFILE=baseline

RUN test -n "${OPENSSL_SHA256}" || { echo "OPENSSL_SHA256 build argument is required" >&2; exit 22; }
RUN test -n "${OPENRESTY_SHA256}" || { echo "OPENRESTY_SHA256 build argument is required" >&2; exit 22; }

RUN dnf install -y --setopt=install_weak_deps=0 \
      gcc gcc-c++ make perl-core perl-IPC-Cmd perl-FindBin \
      pcre-devel zlib-devel wget tar gzip ca-certificates diffutils findutils && \
    dnf clean all

WORKDIR /src
RUN wget -q "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz" \
      -O "openssl-${OPENSSL_VERSION}.tar.gz" && \
    echo "${OPENSSL_SHA256}  openssl-${OPENSSL_VERSION}.tar.gz" | sha256sum -c -

RUN tar -xf "openssl-${OPENSSL_VERSION}.tar.gz" && \
    cd "openssl-${OPENSSL_VERSION}" && \
    ./Configure enable-fips no-tests --prefix=/opt/openssl-${OPENSSL_VERSION} \
      --openssldir=/opt/openssl-${OPENSSL_VERSION}/ssl --libdir=lib64 && \
    make -j"$(nproc)" && \
    make install_sw && \
    make install_fips

RUN LD_LIBRARY_PATH=/opt/openssl-${OPENSSL_VERSION}/lib64 \
    /opt/openssl-${OPENSSL_VERSION}/bin/openssl fipsinstall \
      -module /opt/openssl-${OPENSSL_VERSION}/lib64/ossl-modules/fips.so \
      -out /opt/openssl-${OPENSSL_VERSION}/ssl/fipsmodule.cnf \
      -provider_name fips -section_name fips_sect -self_test_onload

COPY nginx/modules/ngx_http_qprotect_mldsa_module /src/ngx_http_qprotect_mldsa_module
RUN wget -q "https://openresty.org/download/openresty-${OPENRESTY_VERSION}.tar.gz" \
      -O "openresty-${OPENRESTY_VERSION}.tar.gz" && \
    echo "${OPENRESTY_SHA256}  openresty-${OPENRESTY_VERSION}.tar.gz" | sha256sum -c - && \
    tar -xf "openresty-${OPENRESTY_VERSION}.tar.gz" && \
    cd "openresty-${OPENRESTY_VERSION}" && \
    ./configure --prefix=/opt/openresty \
      --with-http_ssl_module --with-http_v2_module \
      --with-http_realip_module --with-http_stub_status_module \
      --with-threads --add-module=/src/ngx_http_qprotect_mldsa_module \
      --with-pcre-jit \
      --with-cc-opt="-I/opt/openssl-${OPENSSL_VERSION}/include" \
      --with-ld-opt="-L/opt/openssl-${OPENSSL_VERSION}/lib64 -Wl,-rpath,/opt/openssl-${OPENSSL_VERSION}/lib64 -ldl" && \
    make -j"$(nproc)" && make install

COPY config/openssl/openssl.cnf /opt/openssl-${OPENSSL_VERSION}/ssl/openssl.cnf

RUN printf '%s\n' \
      "/opt/openssl-${OPENSSL_VERSION}/lib64" \
      > /etc/ld.so.conf.d/openssl-${OPENSSL_VERSION}.conf && ldconfig

# The exact provider/FIPS and algorithm evidence must be supplied for the
# selected upstream release and CMVP policy. Fail closed rather than claiming
# certification from a version or provider filename alone.
RUN export OPENSSL_CONF=/opt/openssl-${OPENSSL_VERSION}/ssl/openssl.cnf \
      OPENSSL_MODULES=/opt/openssl-${OPENSSL_VERSION}/lib64/ossl-modules \
      LD_LIBRARY_PATH=/opt/openssl-${OPENSSL_VERSION}/lib64 && \
    /opt/openssl-${OPENSSL_VERSION}/bin/openssl list -providers | tee /tmp/providers.txt && \
    grep -q "OpenSSL FIPS Provider" /tmp/providers.txt && \
    if [ "${QPROTECT_BUILD_PROFILE}" = "hybrid" ] || [ "${QPROTECT_BUILD_PROFILE}" = "full-pqc" ] || [ "${QPROTECT_BUILD_PROFILE}" = "pqc" ]; then \
      /opt/openssl-${OPENSSL_VERSION}/bin/openssl list -kem-algorithms | grep -E "ML-KEM-768|X25519MLKEM768" && \
      /opt/openssl-${OPENSSL_VERSION}/bin/openssl list -tls-groups | grep -q "X25519MLKEM768"; \
    fi

FROM ${UBI_RUNTIME} AS runtime
ARG OPENSSL_VERSION=3.5.9

RUN microdnf install -y --setopt=install_weak_deps=0 ca-certificates pcre zlib curl-minimal && \
    microdnf clean all

COPY --from=builder /opt/openssl-${OPENSSL_VERSION} /opt/openssl-${OPENSSL_VERSION}
COPY --from=builder /opt/openresty /opt/openresty

ARG QPROTECT_BUILD_PROFILE=baseline
COPY config/nginx/nginx.conf /opt/openresty/nginx/conf/nginx.conf.baseline
COPY config/nginx/nginx.conf.hybrid /opt/openresty/nginx/conf/nginx.conf.hybrid
COPY deploy/openshift/qprotect-full-pqc-nginx.conf /opt/openresty/nginx/conf/nginx.conf.full-pqc
RUN if [ "${QPROTECT_BUILD_PROFILE}" = "hybrid" ]; then \
      cp /opt/openresty/nginx/conf/nginx.conf.hybrid /opt/openresty/nginx/conf/nginx.conf; \
    elif [ "${QPROTECT_BUILD_PROFILE}" = "baseline" ]; then \
      cp /opt/openresty/nginx/conf/nginx.conf.baseline /opt/openresty/nginx/conf/nginx.conf; \
    elif [ "${QPROTECT_BUILD_PROFILE}" = "full-pqc" ]; then \
      cp /opt/openresty/nginx/conf/nginx.conf.full-pqc /opt/openresty/nginx/conf/nginx.conf; \
    else \
      echo "Unsupported QPROTECT_BUILD_PROFILE: ${QPROTECT_BUILD_PROFILE}" >&2; exit 22; \
    fi
COPY lua /opt/openresty/nginx/lua
COPY --chmod=0755 scripts/runtime-probe.sh /usr/local/bin/qprotect-runtime-probe
COPY --chmod=0755 scripts/image-assertions.sh /usr/local/bin/qprotect-image-assertions

RUN printf '%s\n' \
      "/opt/openssl-${OPENSSL_VERSION}/lib64" \
      > /etc/ld.so.conf.d/openssl-${OPENSSL_VERSION}.conf && ldconfig && \
    mkdir -p /opt/openresty/nginx/logs \
      /opt/openresty/nginx/client_body_temp \
      /opt/openresty/nginx/proxy_temp \
      /opt/openresty/nginx/fastcgi_temp \
      /opt/openresty/nginx/uwsgi_temp \
      /opt/openresty/nginx/scgi_temp /var/run && \
    chgrp -R 0 /opt/openresty/nginx/logs \
      /opt/openresty/nginx/client_body_temp \
      /opt/openresty/nginx/proxy_temp \
      /opt/openresty/nginx/fastcgi_temp \
      /opt/openresty/nginx/uwsgi_temp \
      /opt/openresty/nginx/scgi_temp /var/run && \
    chmod -R g=u /opt/openresty/nginx/logs \
      /opt/openresty/nginx/client_body_temp \
      /opt/openresty/nginx/proxy_temp \
      /opt/openresty/nginx/fastcgi_temp \
      /opt/openresty/nginx/uwsgi_temp \
      /opt/openresty/nginx/scgi_temp /var/run

ENV OPENSSL_CONF=/opt/openssl-${OPENSSL_VERSION}/ssl/openssl.cnf \
    OPENSSL_MODULES=/opt/openssl-${OPENSSL_VERSION}/lib64/ossl-modules \
    LD_LIBRARY_PATH=/opt/openssl-${OPENSSL_VERSION}/lib64 \
    PATH=/opt/openresty/nginx/sbin:/opt/openssl-${OPENSSL_VERSION}/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    QPROTECT_UPSTREAM_HOST=qprotect-upstream \
    QPROTECT_UPSTREAM_PORT=9443

RUN /usr/local/bin/qprotect-image-assertions

USER 1001
EXPOSE 8443

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD curl -kfsS https://127.0.0.1:8443/healthz || exit 1

CMD ["sh", "-c", "host=${QPROTECT_UPSTREAM_HOST:-qprotect-upstream}; case \"$host\" in ''|*[!A-Za-z0-9.-]*) echo 'invalid QPROTECT_UPSTREAM_HOST' >&2; exit 1;; esac; port=${QPROTECT_UPSTREAM_PORT:-9443}; case \"$port\" in ''|*[!0-9]*) echo 'invalid QPROTECT_UPSTREAM_PORT' >&2; exit 1;; esac; jwks_path=${QPROTECT_SESSION_JWKS_PATH:-/.well-known/jwks.json}; case \"$jwks_path\" in /*) ;; *) echo 'QPROTECT_SESSION_JWKS_PATH must be an absolute URI path' >&2; exit 1;; esac; case \"$jwks_path\" in *[!A-Za-z0-9._~/-]*) echo 'invalid QPROTECT_SESSION_JWKS_PATH' >&2; exit 1;; esac; case \"/$jwks_path/\" in *'/../'*|*'/./'*) echo 'invalid QPROTECT_SESSION_JWKS_PATH' >&2; exit 1;; esac; sed -e \"s|{{QPROTECT_UPSTREAM_HOST}}|$host|g\" -e \"s|{{QPROTECT_UPSTREAM_PORT}}|$port|g\" -e \"s|{{QPROTECT_SESSION_JWKS_PATH}}|$jwks_path|g\" /opt/openresty/nginx/conf/nginx.conf > /tmp/nginx.conf && exec /opt/openresty/nginx/sbin/nginx -p /opt/openresty/nginx/ -c /tmp/nginx.conf -g 'daemon off;'"]
