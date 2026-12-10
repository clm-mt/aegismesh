# Stock nginx + the KeyWitness dynamic module (no LD_PRELOAD). Build the module against the same
# nginx version as the runtime image (--with-compat), then copy only the .so.
ARG NGINX_VERSION=1.31.4
ARG NGINX_SHA256=e6f20b644a17a643f059ae6467a1971fe2811587d025e071068753a1f1e3b3c3
FROM nginx:${NGINX_VERSION}-alpine AS build
ARG NGINX_VERSION
ARG NGINX_SHA256
RUN apk add --no-cache gcc make musl-dev openssl-dev pcre2-dev zlib-dev linux-headers curl
WORKDIR /src
RUN curl -fsSLO https://nginx.org/download/nginx-${NGINX_VERSION}.tar.gz && echo "${NGINX_SHA256}  nginx-${NGINX_VERSION}.tar.gz" | sha256sum -c - && tar xzf nginx-${NGINX_VERSION}.tar.gz
COPY config ngx_http_keywitness_module.c /src/keywitness/
RUN cd nginx-${NGINX_VERSION} && ./configure --with-compat --with-http_ssl_module --add-dynamic-module=/src/keywitness \
    && make modules && cp objs/ngx_http_keywitness_module.so /src/

FROM nginx:${NGINX_VERSION}-alpine
COPY --from=build /src/ngx_http_keywitness_module.so /usr/lib/nginx/modules/
RUN sed -i '1i load_module modules/ngx_http_keywitness_module.so;' /etc/nginx/nginx.conf \
 && sed -i '1i load_module modules/ngx_http_acme_module.so;' /etc/nginx/nginx.conf
