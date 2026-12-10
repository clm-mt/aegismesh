# Stock nginx (OpenSSL 3.5: ML-KEM hybrid key exchange) + the AegisMesh LD_PRELOAD shim.
FROM nginx:1.31.4-alpine AS build
RUN apk add --no-cache gcc musl-dev openssl-dev
COPY rpk_shim.c /src/
RUN gcc -O2 -Wall -Wextra -shared -fPIC -o /src/aegis_shim.so /src/rpk_shim.c -lssl

FROM nginx:1.31.4-alpine
COPY --from=build /src/aegis_shim.so /usr/lib/aegis_shim.so
# nginx's own ACME module (ships in the stock image): TLS-ALPN-01 renewal on port 443.
RUN sed -i '1i load_module modules/ngx_http_acme_module.so;' /etc/nginx/nginx.conf
ENV LD_PRELOAD=/usr/lib/aegis_shim.so
