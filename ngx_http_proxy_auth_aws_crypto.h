#ifndef _NGX_HTTP_PROXY_AUTH_AWS_CRYPTO_H_INCLUDED_
#define _NGX_HTTP_PROXY_AUTH_AWS_CRYPTO_H_INCLUDED_


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include <openssl/sha.h>


ngx_str_t *ngx_http_proxy_auth_aws_hash_sha256(ngx_http_request_t *r,
    const ngx_str_t *blob);
ngx_int_t ngx_http_proxy_auth_aws_sign_sha256(const ngx_str_t *blob,
    const ngx_str_t *signing_key, u_char *md);
ngx_str_t *ngx_http_proxy_auth_aws_sign_sha256_hex(ngx_http_request_t *r,
    const ngx_str_t *blob, const ngx_str_t *signing_key);

#endif /* _NGX_HTTP_PROXY_AUTH_AWS_CRYPTO_H_INCLUDED_ */
