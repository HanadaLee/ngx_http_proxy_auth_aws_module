
/*
 * Copyright (C) 2010 Arvind Jayaprakash
 * Copyright (C) Hanada
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#if (NGX_EXPR)
#include <ngx_http_expr_module.h>
#endif
#if (NGX_HTTP_PROXY_FILTER)
#include <ngx_http_proxy_filter_module.h>
#endif

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>


typedef struct {
    ngx_array_t               *bypass;

#if (NGX_EXPR)
    ngx_array_t               *enable;
#if !(NGX_HTTP_PROXY_FILTER) && (NGX_HTTP_CACHE)
    ngx_array_t               *convert_head;
#endif

    ngx_array_t               *access_key;
    ngx_array_t               *key_scope;
    ngx_array_t               *signing_key;
    ngx_array_t               *secret_key;
    ngx_array_t               *region;

#if !(NGX_HTTP_PROXY_FILTER)
    ngx_array_t               *host;
    ngx_array_t               *uri;
#endif
#else
    ngx_flag_t                 enable;
#if !(NGX_HTTP_PROXY_FILTER) && (NGX_HTTP_CACHE)
    ngx_flag_t                 convert_head;
#endif

    ngx_str_t                  access_key;
    ngx_str_t                  key_scope;
    ngx_str_t                  signing_key;
    ngx_str_t                  secret_key;
    ngx_str_t                  region;
    ngx_str_t                  signing_key_decoded;

#if !(NGX_HTTP_PROXY_FILTER)
    ngx_http_complex_value_t  *host;
    ngx_http_complex_value_t  *uri;
#endif
#endif
} ngx_http_proxy_auth_aws_loc_conf_t;


typedef struct {
    ngx_str_t  *access_key;
    ngx_str_t  *signing_key;
    ngx_str_t  *key_scope;
    ngx_str_t  *secret_key;
    ngx_str_t  *region;
    ngx_str_t  *host;
    ngx_str_t  *uri;
    ngx_str_t  *method;
} ngx_http_proxy_auth_aws_params_t;


typedef struct {
    ngx_str_t  authorization;
    ngx_str_t  date;
    ngx_str_t  content_sha256;
} ngx_http_proxy_auth_aws_headers_t;


typedef struct {
    ngx_str_t   name;
    ngx_uint_t  hash;
    size_t      offset;
} ngx_http_proxy_auth_aws_header_t;


#if (NGX_HTTP_PROXY_FILTER)
static ngx_int_t ngx_http_proxy_auth_aws_request_filter(ngx_http_request_t *r,
    ngx_http_proxy_filter_ctx_t *ctx);
static ngx_int_t ngx_http_proxy_auth_aws_set_header(ngx_http_request_t *r,
    ngx_list_t *headers, ngx_http_proxy_auth_aws_header_t *field,
    ngx_str_t *value);
#else
static ngx_int_t ngx_http_proxy_auth_aws_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_proxy_auth_aws_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_proxy_auth_aws_add_variables(ngx_conf_t *cf);
#endif

static ngx_int_t ngx_http_proxy_auth_aws_enabled(ngx_http_request_t *r,
    ngx_http_proxy_auth_aws_loc_conf_t *conf);
static ngx_int_t ngx_http_proxy_auth_aws_check_method(ngx_str_t *method);
static ngx_int_t ngx_http_proxy_auth_aws_sign_headers(ngx_http_request_t *r,
    ngx_http_proxy_auth_aws_loc_conf_t *conf, ngx_str_t *host, ngx_str_t *uri,
    ngx_str_t *method, ngx_http_proxy_auth_aws_headers_t *headers);

static ngx_int_t ngx_http_proxy_auth_aws_sign(ngx_http_request_t *r,
    ngx_http_proxy_auth_aws_params_t *params,
    ngx_http_proxy_auth_aws_headers_t *headers);
static ngx_int_t ngx_http_proxy_auth_aws_signing_key(ngx_http_request_t *r,
    ngx_http_proxy_auth_aws_params_t *params, ngx_str_t *signing_key,
    ngx_str_t *scope);
static ngx_int_t ngx_http_proxy_auth_aws_canonical_request(
    ngx_http_request_t *r, ngx_http_proxy_auth_aws_params_t *params,
    ngx_http_proxy_auth_aws_headers_t *headers, ngx_str_t *request);
static ngx_int_t ngx_http_proxy_auth_aws_canonical_query(ngx_http_request_t *r,
    ngx_str_t *args, ngx_str_t *query);
static int ngx_libc_cdecl ngx_http_proxy_auth_aws_cmp_args(const void *one,
    const void *two);
static ngx_int_t ngx_http_proxy_auth_aws_decode(ngx_http_request_t *r,
    ngx_str_t *src, ngx_str_t *dst);
static ngx_int_t ngx_http_proxy_auth_aws_encode(ngx_http_request_t *r,
    ngx_str_t *src, ngx_str_t *dst, ngx_uint_t path);
static size_t ngx_http_proxy_auth_aws_utf8_sequence(u_char *p, size_t len,
    ngx_uint_t *valid);
static ngx_int_t ngx_http_proxy_auth_aws_hmac(const ngx_str_t *key,
    const ngx_str_t *data, u_char *md);

static void *ngx_http_proxy_auth_aws_create_loc_conf(ngx_conf_t *cf);
static char *ngx_http_proxy_auth_aws_merge_loc_conf(ngx_conf_t *cf,
    void *parent, void *child);
#if (NGX_EXPR)
static char *ngx_http_proxy_auth_aws_set_signing_key(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
#endif
static ngx_int_t ngx_http_proxy_auth_aws_decode_key(ngx_conf_t *cf,
    ngx_str_t *key, ngx_str_t *decoded);
static ngx_int_t ngx_http_proxy_auth_aws_init(ngx_conf_t *cf);


static ngx_command_t  ngx_http_proxy_auth_aws_commands[] = {

    { ngx_string("proxy_auth_aws"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF
#if (NGX_EXPR)
                        |NGX_HTTP_MAIN_WHEN_CONF|NGX_HTTP_SRV_WHEN_CONF
                        |NGX_HTTP_LOC_WHEN_CONF
#endif
                        |NGX_CONF_FLAG,
#if (NGX_EXPR)
      ngx_conf_set_conditional_flag_slot,
#else
      ngx_conf_set_flag_slot,
#endif
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_proxy_auth_aws_loc_conf_t, enable),
      NULL },

    { ngx_string("proxy_auth_aws_bypass"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_1MORE,
      ngx_http_set_predicate_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_proxy_auth_aws_loc_conf_t, bypass),
      NULL },

    { ngx_string("proxy_auth_aws_access_key"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF
#if (NGX_EXPR)
                        |NGX_HTTP_MAIN_WHEN_CONF|NGX_HTTP_SRV_WHEN_CONF
                        |NGX_HTTP_LOC_WHEN_CONF
#endif
                        |NGX_CONF_TAKE1,
#if (NGX_EXPR)
      ngx_conf_set_conditional_str_slot,
#else
      ngx_conf_set_str_slot,
#endif
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_proxy_auth_aws_loc_conf_t, access_key),
      NULL },

    { ngx_string("proxy_auth_aws_key_scope"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF
#if (NGX_EXPR)
                        |NGX_HTTP_MAIN_WHEN_CONF|NGX_HTTP_SRV_WHEN_CONF
                        |NGX_HTTP_LOC_WHEN_CONF
#endif
                        |NGX_CONF_TAKE1,
#if (NGX_EXPR)
      ngx_conf_set_conditional_str_slot,
#else
      ngx_conf_set_str_slot,
#endif
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_proxy_auth_aws_loc_conf_t, key_scope),
      NULL },

    { ngx_string("proxy_auth_aws_signing_key"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF
#if (NGX_EXPR)
                        |NGX_HTTP_MAIN_WHEN_CONF|NGX_HTTP_SRV_WHEN_CONF
                        |NGX_HTTP_LOC_WHEN_CONF
#endif
                        |NGX_CONF_TAKE1,
#if (NGX_EXPR)
      ngx_http_proxy_auth_aws_set_signing_key,
#else
      ngx_conf_set_str_slot,
#endif
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_proxy_auth_aws_loc_conf_t, signing_key),
      NULL },

    { ngx_string("proxy_auth_aws_secret_key"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF
#if (NGX_EXPR)
                        |NGX_HTTP_MAIN_WHEN_CONF|NGX_HTTP_SRV_WHEN_CONF
                        |NGX_HTTP_LOC_WHEN_CONF
#endif
                        |NGX_CONF_TAKE1,
#if (NGX_EXPR)
      ngx_conf_set_conditional_str_slot,
#else
      ngx_conf_set_str_slot,
#endif
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_proxy_auth_aws_loc_conf_t, secret_key),
      NULL },

    { ngx_string("proxy_auth_aws_region"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF
#if (NGX_EXPR)
                        |NGX_HTTP_MAIN_WHEN_CONF|NGX_HTTP_SRV_WHEN_CONF
                        |NGX_HTTP_LOC_WHEN_CONF
#endif
                        |NGX_CONF_TAKE1,
#if (NGX_EXPR)
      ngx_conf_set_conditional_str_slot,
#else
      ngx_conf_set_str_slot,
#endif
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_proxy_auth_aws_loc_conf_t, region),
      NULL },

#if !(NGX_HTTP_PROXY_FILTER)

    { ngx_string("proxy_auth_aws_host"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF
#if (NGX_EXPR)
                        |NGX_HTTP_MAIN_WHEN_CONF|NGX_HTTP_SRV_WHEN_CONF
                        |NGX_HTTP_LOC_WHEN_CONF
#endif
                        |NGX_CONF_TAKE1,
#if (NGX_EXPR)
      ngx_http_set_expr_complex_value_slot,
#else
      ngx_http_set_complex_value_slot,
#endif
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_proxy_auth_aws_loc_conf_t, host),
      NULL },

    { ngx_string("proxy_auth_aws_uri"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF
#if (NGX_EXPR)
                        |NGX_HTTP_MAIN_WHEN_CONF|NGX_HTTP_SRV_WHEN_CONF
                        |NGX_HTTP_LOC_WHEN_CONF
#endif
                        |NGX_CONF_TAKE1,
#if (NGX_EXPR)
      ngx_http_set_expr_complex_value_slot,
#else
      ngx_http_set_complex_value_slot,
#endif
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_proxy_auth_aws_loc_conf_t, uri),
      NULL },

#if (NGX_HTTP_CACHE)
    { ngx_string("proxy_auth_aws_convert_head"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF
#if (NGX_EXPR)
                        |NGX_HTTP_MAIN_WHEN_CONF|NGX_HTTP_SRV_WHEN_CONF
                        |NGX_HTTP_LOC_WHEN_CONF
#endif
                        |NGX_CONF_FLAG,
#if (NGX_EXPR)
      ngx_conf_set_conditional_flag_slot,
#else
      ngx_conf_set_flag_slot,
#endif
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_proxy_auth_aws_loc_conf_t, convert_head),
      NULL },
#endif
#endif

      ngx_null_command
};


static ngx_http_module_t  ngx_http_proxy_auth_aws_module_ctx = {
#if (NGX_HTTP_PROXY_FILTER)
    NULL,                                       /* preconfiguration */
#else
    ngx_http_proxy_auth_aws_add_variables,      /* preconfiguration */
#endif
    ngx_http_proxy_auth_aws_init,               /* postconfiguration */

    NULL,                                       /* create main conf */
    NULL,                                       /* init main conf */

    NULL,                                       /* create server conf */
    NULL,                                       /* merge server conf */

    ngx_http_proxy_auth_aws_create_loc_conf,    /* create loc conf */
    ngx_http_proxy_auth_aws_merge_loc_conf      /* merge loc conf */
};


ngx_module_t  ngx_http_proxy_auth_aws_module = {
    NGX_MODULE_V1,
    &ngx_http_proxy_auth_aws_module_ctx,        /* module context */
    ngx_http_proxy_auth_aws_commands,           /* module directives */
    NGX_HTTP_MODULE,                            /* module type */
    NULL,                                       /* init master */
    NULL,                                       /* init module */
    NULL,                                       /* init process */
    NULL,                                       /* init thread */
    NULL,                                       /* exit thread */
    NULL,                                       /* exit process */
    NULL,                                       /* exit master */
    NGX_MODULE_V1_PADDING
};


#if (NGX_EXPR)
static const ngx_str_t  ngx_http_proxy_auth_aws_empty = ngx_null_string;
static const ngx_str_t  ngx_http_proxy_auth_aws_default_region =
    ngx_string("us-east-1");
#endif

static const ngx_str_t  ngx_http_proxy_auth_aws_service = ngx_string("s3");
static const ngx_str_t  ngx_http_proxy_auth_aws_scope_end =
    ngx_string("aws4_request");

static ngx_str_t  ngx_http_proxy_auth_aws_signed_headers =
    ngx_string("host;x-amz-content-sha256;x-amz-date");

static ngx_str_t  ngx_http_proxy_auth_aws_empty_hash =
    ngx_string("e3b0c44298fc1c149afbf4c8996fb924"
               "27ae41e4649b934ca495991b7852b855");


static ngx_http_proxy_auth_aws_header_t  ngx_http_proxy_auth_aws_headers[] = {

    { ngx_string("x-amz-content-sha256"), 0,
      offsetof(ngx_http_proxy_auth_aws_headers_t, content_sha256) },

    { ngx_string("x-amz-date"), 0,
      offsetof(ngx_http_proxy_auth_aws_headers_t, date) },

    { ngx_string("authorization"), 0,
      offsetof(ngx_http_proxy_auth_aws_headers_t, authorization) },

    { ngx_null_string, 0, 0 }
};


#if !(NGX_HTTP_PROXY_FILTER)

static ngx_http_variable_t  ngx_http_proxy_auth_aws_vars[] = {

    { ngx_string("proxy_auth_aws_authorization"), NULL,
      ngx_http_proxy_auth_aws_variable,
      (uintptr_t) &ngx_http_proxy_auth_aws_headers[2],
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("proxy_auth_aws_date"), NULL,
      ngx_http_proxy_auth_aws_variable,
      (uintptr_t) &ngx_http_proxy_auth_aws_headers[1],
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("proxy_auth_aws_content_sha256"), NULL,
      ngx_http_proxy_auth_aws_variable,
      (uintptr_t) &ngx_http_proxy_auth_aws_headers[0],
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

      ngx_http_null_variable
};

#endif


#if (NGX_HTTP_PROXY_FILTER)

static ngx_int_t
ngx_http_proxy_auth_aws_request_filter(ngx_http_request_t *r,
    ngx_http_proxy_filter_ctx_t *ctx)
{
    ngx_int_t                            rc;
    ngx_str_t                           *host, *uri, *method, *value;
    ngx_http_proxy_auth_aws_header_t    *field;
    ngx_http_proxy_auth_aws_headers_t    headers;
    ngx_http_proxy_auth_aws_loc_conf_t  *conf;

    if (ctx->headers == NULL) {
        return NGX_DECLINED;
    }

    conf = ngx_http_get_module_loc_conf(r, ngx_http_proxy_auth_aws_module);

    rc = ngx_http_proxy_auth_aws_enabled(r, conf);
    if (rc != NGX_OK) {
        return rc;
    }

    if (ngx_http_proxy_filter_get_method(r, ctx, &method) != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "proxy_auth_aws: failed to get method");
        return NGX_ERROR;
    }

    if (ngx_http_proxy_auth_aws_check_method(method) != NGX_OK) {
        return NGX_DECLINED;
    }

    if (ngx_http_proxy_filter_get_host(r, ctx, &host) != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "proxy_auth_aws: host header not found");
        return NGX_ERROR;
    }

    if (host == NULL || host->len == 0 || host->data == NULL) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "proxy_auth_aws: host header is empty");
        return NGX_ERROR;
    }

    if (ngx_http_proxy_filter_get_uri(r, ctx, &uri) != NGX_OK
        || uri == NULL)
    {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "proxy_auth_aws: failed to get URI");
        return NGX_ERROR;
    }

    if (ngx_http_proxy_auth_aws_sign_headers(r, conf, host, uri, method,
                                             &headers)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    for (field = ngx_http_proxy_auth_aws_headers; field->name.len; field++) {
        value = (ngx_str_t *) ((u_char *) &headers + field->offset);

        if (ngx_http_proxy_auth_aws_set_header(r, ctx->headers, field, value)
            != NGX_OK)
        {
            return NGX_ERROR;
        }
    }

    return NGX_DECLINED;
}


static ngx_int_t
ngx_http_proxy_auth_aws_set_header(ngx_http_request_t *r, ngx_list_t *headers,
    ngx_http_proxy_auth_aws_header_t *field, ngx_str_t *value)
{
    ngx_str_t        *key;
    ngx_uint_t        i, matched;
    ngx_list_part_t  *part;
    ngx_table_elt_t  *h;

    key = &field->name;
    matched = 0;
    part = &headers->part;
    h = part->elts;

    for (i = 0; /* void */; i++) {

        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }

            part = part->next;
            h = part->elts;
            i = 0;
        }

        if (h[i].hash == 0) {
            continue;
        }

        if (h[i].key.len != key->len) {
            continue;
        }

        if (ngx_strncasecmp(h[i].key.data, key->data, key->len) != 0) {
            continue;
        }

        if (matched) {
            h[i].hash = 0;
            h[i].value.len = 0;
            h[i].next = NULL;
            continue;
        }

        h[i].hash = field->hash;
        h[i].key = *key;
        h[i].value = *value;
        matched = 1;
    }

    if (matched) {
        return NGX_OK;
    }

    h = ngx_list_push(headers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    ngx_memzero(h, sizeof(ngx_table_elt_t));

    h->hash = field->hash;
    h->key = *key;
    h->value = *value;

    h->lowcase_key = ngx_pnalloc(r->pool, h->key.len);
    if (h->lowcase_key == NULL) {
        h->hash = 0;
        return NGX_ERROR;
    }

    ngx_strlow(h->lowcase_key, h->key.data, h->key.len);

    return NGX_OK;
}

#else

static ngx_int_t
ngx_http_proxy_auth_aws_handler(ngx_http_request_t *r)
{
    ngx_int_t                            rc;
    ngx_str_t                            host, uri, *method;
#if (NGX_HTTP_CACHE)
    ngx_flag_t                           convert_head;
#endif
    ngx_http_complex_value_t            *cv;
    ngx_http_proxy_auth_aws_headers_t   *headers;
    ngx_http_proxy_auth_aws_loc_conf_t  *conf;

    if (ngx_http_get_module_ctx(r, ngx_http_proxy_auth_aws_module)) {
        return NGX_DECLINED;
    }

    conf = ngx_http_get_module_loc_conf(r, ngx_http_proxy_auth_aws_module);

    rc = ngx_http_proxy_auth_aws_enabled(r, conf);
    if (rc != NGX_OK) {
        return rc;
    }

    method = &r->method_name;

#if (NGX_HTTP_CACHE)

#if (NGX_EXPR)
    convert_head = ngx_http_get_expr_flag_value(r, conf->convert_head);
#else
    convert_head = conf->convert_head;
#endif

    if (r->method == NGX_HTTP_HEAD && convert_head) {
        method = &ngx_http_core_get_method;
    }

#endif

    if (method->len == 0 || method->data == NULL) {
        return NGX_ERROR;
    }

    if (ngx_http_proxy_auth_aws_check_method(method) != NGX_OK) {
        return NGX_DECLINED;
    }

#if (NGX_EXPR)
    cv = ngx_http_get_expr_ptr_value(r, conf->host);
#else
    cv = conf->host;
#endif

    if (cv == NULL) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "proxy_auth_aws: host is not set");
        return NGX_ERROR;
    }

    if (ngx_http_complex_value(r, cv, &host) != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "proxy_auth_aws: failed to evaluate host");
        return NGX_ERROR;
    }

    if (host.len == 0) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "proxy_auth_aws: host is empty");
        return NGX_ERROR;
    }

#if (NGX_EXPR)
    cv = ngx_http_get_expr_ptr_value(r, conf->uri);
#else
    cv = conf->uri;
#endif

    if (cv == NULL) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "proxy_auth_aws: URI is not set");
        return NGX_ERROR;
    }

    if (ngx_http_complex_value(r, cv, &uri) != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "proxy_auth_aws: failed to evaluate URI");
        return NGX_ERROR;
    }

    if (uri.len == 0 || uri.data[0] != '/') {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "proxy_auth_aws: URI is empty or does not start with /");
        return NGX_ERROR;
    }

    headers = ngx_palloc(r->pool, sizeof(ngx_http_proxy_auth_aws_headers_t));
    if (headers == NULL) {
        return NGX_ERROR;
    }

    if (ngx_http_proxy_auth_aws_sign_headers(r, conf, &host, &uri, method,
                                             headers)
        != NGX_OK)
    {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    ngx_http_set_ctx(r, headers, ngx_http_proxy_auth_aws_module);

    return NGX_DECLINED;
}


static ngx_int_t
ngx_http_proxy_auth_aws_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_str_t                          *value;
    ngx_uint_t                          i;
    ngx_list_part_t                    *part;
    ngx_table_elt_t                    *header;
    ngx_http_proxy_auth_aws_header_t   *field;
    ngx_http_proxy_auth_aws_headers_t  *headers;

    field = (ngx_http_proxy_auth_aws_header_t *) data;
    headers = ngx_http_get_module_ctx(r, ngx_http_proxy_auth_aws_module);

    if (headers) {
        value = (ngx_str_t *) ((u_char *) headers + field->offset);
        v->len = value->len;
        v->data = value->data;
        v->valid = 1;
        v->no_cacheable = 0;
        v->not_found = 0;

        return NGX_OK;
    }

    part = &r->headers_in.headers.part;
    header = part->elts;

    for (i = 0; /* void */; i++) {

        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }

            part = part->next;
            header = part->elts;
            i = 0;
        }

        if (header[i].hash == 0) {
            continue;
        }

        if (field->hash == header[i].hash
            && field->name.len == header[i].key.len
            && ngx_strncmp(field->name.data, header[i].lowcase_key,
                           field->name.len)
               == 0)
        {
            v->len = header[i].value.len;
            v->data = header[i].value.data;
            v->valid = 1;
            v->no_cacheable = 0;
            v->not_found = 0;

            return NGX_OK;
        }
    }

    v->not_found = 1;
    return NGX_OK;
}

#endif


static ngx_int_t
ngx_http_proxy_auth_aws_enabled(ngx_http_request_t *r,
    ngx_http_proxy_auth_aws_loc_conf_t *conf)
{
#if (NGX_EXPR)
    if (!ngx_http_get_expr_flag_value(r, conf->enable)) {
#else
    if (!conf->enable) {
#endif
        return NGX_DECLINED;
    }

    return ngx_http_test_predicates(r, conf->bypass);
}


static ngx_int_t
ngx_http_proxy_auth_aws_check_method(ngx_str_t *method)
{
    /* Signing requests with a payload is not supported. */

    if ((method->len == 3 && ngx_strncmp(method->data, "GET", 3) == 0)
        || (method->len == 4 && ngx_strncmp(method->data, "HEAD", 4) == 0)
        || (method->len == 7 && ngx_strncmp(method->data, "OPTIONS", 7) == 0))
    {
        return NGX_OK;
    }

    return NGX_DECLINED;
}


static ngx_int_t
ngx_http_proxy_auth_aws_sign_headers(ngx_http_request_t *r,
    ngx_http_proxy_auth_aws_loc_conf_t *conf, ngx_str_t *host, ngx_str_t *uri,
    ngx_str_t *method, ngx_http_proxy_auth_aws_headers_t *headers)
{
    ngx_http_proxy_auth_aws_params_t  params;

#if (NGX_EXPR)
    params.access_key = ngx_http_get_expr_str_value(r, conf->access_key);
    params.key_scope = ngx_http_get_expr_str_value(r, conf->key_scope);
    params.signing_key = ngx_http_get_expr_str_value(r, conf->signing_key);
    params.secret_key = ngx_http_get_expr_str_value(r, conf->secret_key);
    params.region = ngx_http_get_expr_str_value(r, conf->region);

    if (params.access_key == NULL || params.key_scope == NULL
        || params.signing_key == NULL || params.secret_key == NULL
        || params.region == NULL)
    {
        return NGX_ERROR;
    }

#else
    params.access_key = &conf->access_key;
    params.key_scope = &conf->key_scope;
    params.signing_key = &conf->signing_key_decoded;
    params.secret_key = &conf->secret_key;
    params.region = &conf->region;
#endif

    params.host = host;
    params.uri = uri;
    params.method = method;

    return ngx_http_proxy_auth_aws_sign(r, &params, headers);
}


static ngx_int_t
ngx_http_proxy_auth_aws_sign(ngx_http_request_t *r,
    ngx_http_proxy_auth_aws_params_t *params,
    ngx_http_proxy_auth_aws_headers_t *headers)
{
    u_char    *p, md[SHA256_DIGEST_LENGTH];
    size_t     len;
    ngx_tm_t   tm;
    ngx_str_t  key, scope, request, to_sign, *names, *auth;

    if (params->access_key->len == 0) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "proxy_auth_aws: access key is not set");
        return NGX_ERROR;
    }

    if (params->signing_key->len) {
        if (params->key_scope->len == 0) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "proxy_auth_aws: key scope is not set");
            return NGX_ERROR;
        }

        key = *params->signing_key;
        scope = *params->key_scope;

    } else {
        if (ngx_http_proxy_auth_aws_signing_key(r, params, &key, &scope)
            != NGX_OK)
        {
            return NGX_ERROR;
        }
    }

    headers->date.len = sizeof("19700101T000000Z") - 1;
    headers->date.data = ngx_pnalloc(r->pool, headers->date.len);
    if (headers->date.data == NULL) {
        return NGX_ERROR;
    }

    ngx_gmtime(r->start_sec, &tm);
    ngx_sprintf(headers->date.data, "%04d%02d%02dT%02d%02d%02dZ",
                tm.ngx_tm_year, tm.ngx_tm_mon, tm.ngx_tm_mday,
                tm.ngx_tm_hour, tm.ngx_tm_min, tm.ngx_tm_sec);

    headers->content_sha256 = ngx_http_proxy_auth_aws_empty_hash;

    if (ngx_http_proxy_auth_aws_canonical_request(r, params, headers, &request)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    if (EVP_Digest(request.data, request.len, md, NULL, EVP_sha256(), NULL)
        != 1)
    {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "proxy_auth_aws: EVP_Digest() failed");
        return NGX_ERROR;
    }

    len = sizeof("AWS4-HMAC-SHA256\n") - 1 + headers->date.len + 1
          + scope.len + 1 + 2 * SHA256_DIGEST_LENGTH;

    to_sign.data = ngx_pnalloc(r->pool, len);
    if (to_sign.data == NULL) {
        return NGX_ERROR;
    }

    p = ngx_sprintf(to_sign.data, "AWS4-HMAC-SHA256\n%V\n%V\n",
                    &headers->date, &scope);
    p = ngx_hex_dump(p, md, SHA256_DIGEST_LENGTH);
    to_sign.len = p - to_sign.data;

    if (ngx_http_proxy_auth_aws_hmac(&key, &to_sign, md) != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "proxy_auth_aws: HMAC() failed while signing request");
        return NGX_ERROR;
    }

    names = &ngx_http_proxy_auth_aws_signed_headers;
    auth = &headers->authorization;
    len = sizeof("AWS4-HMAC-SHA256 Credential=") - 1
          + params->access_key->len + 1 + scope.len
          + sizeof(",SignedHeaders=") - 1 + names->len
          + sizeof(",Signature=") - 1 + 2 * SHA256_DIGEST_LENGTH;

    auth->data = ngx_pnalloc(r->pool, len);
    if (auth->data == NULL) {
        return NGX_ERROR;
    }

    p = ngx_sprintf(auth->data, "AWS4-HMAC-SHA256 Credential=%V/%V,"
                                "SignedHeaders=%V,Signature=",
                    params->access_key, &scope, names);
    p = ngx_hex_dump(p, md, SHA256_DIGEST_LENGTH);
    auth->len = p - auth->data;

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_auth_aws_signing_key(ngx_http_request_t *r,
    ngx_http_proxy_auth_aws_params_t *params, ngx_str_t *signing_key,
    ngx_str_t *scope)
{
    u_char    *p, *secret, md[2][SHA256_DIGEST_LENGTH];
    size_t     len;
    ngx_tm_t   tm;
    ngx_int_t  rc;
    ngx_str_t  key, date, *region;

    if (params->secret_key->len == 0) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "proxy_auth_aws: secret key is not set");
        return NGX_ERROR;
    }

    if (params->secret_key->len > INT_MAX - (sizeof("AWS4") - 1)) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "proxy_auth_aws: secret key is too long");
        return NGX_ERROR;
    }

    region = params->region;

    if (region->len == 0) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "proxy_auth_aws: region is not set");
        return NGX_ERROR;
    }

    scope->len = sizeof("19700101//s3/aws4_request") - 1 + region->len;
    scope->data = ngx_pnalloc(r->pool, scope->len);
    if (scope->data == NULL) {
        return NGX_ERROR;
    }

    ngx_gmtime(ngx_time(), &tm);
    p = ngx_sprintf(scope->data, "%04d%02d%02d",
                    tm.ngx_tm_year, tm.ngx_tm_mon, tm.ngx_tm_mday);
    date.data = scope->data;
    date.len = p - scope->data;
    ngx_sprintf(p, "/%V/s3/aws4_request", region);

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "proxy auth aws key scope: \"%V\"", scope);

    signing_key->len = SHA256_DIGEST_LENGTH;
    signing_key->data = ngx_pnalloc(r->pool, signing_key->len);
    if (signing_key->data == NULL) {
        return NGX_ERROR;
    }

    len = sizeof("AWS4") - 1 + params->secret_key->len;
    secret = ngx_pnalloc(r->pool, len);
    if (secret == NULL) {
        return NGX_ERROR;
    }

    p = ngx_cpymem(secret, "AWS4", sizeof("AWS4") - 1);
    ngx_memcpy(p, params->secret_key->data, params->secret_key->len);

    key.data = secret;
    key.len = len;
    rc = NGX_ERROR;

    /* Alternate buffers so the key and the digest never overlap. */

    if (ngx_http_proxy_auth_aws_hmac(&key, &date, md[0]) != NGX_OK) {
        goto done;
    }

    key.data = md[0];
    key.len = SHA256_DIGEST_LENGTH;

    if (ngx_http_proxy_auth_aws_hmac(&key, region, md[1]) != NGX_OK) {
        goto done;
    }

    key.data = md[1];

    if (ngx_http_proxy_auth_aws_hmac(&key, &ngx_http_proxy_auth_aws_service,
                                     md[0])
        != NGX_OK)
    {
        goto done;
    }

    key.data = md[0];
    rc = ngx_http_proxy_auth_aws_hmac(&key, &ngx_http_proxy_auth_aws_scope_end,
                                      signing_key->data);

done:

    ngx_explicit_memzero(secret, len);
    ngx_explicit_memzero(md, sizeof(md));

    if (rc != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "proxy_auth_aws: HMAC() failed while deriving "
                      "the signing key");
    }

    return rc;
}


static ngx_int_t
ngx_http_proxy_auth_aws_canonical_request(ngx_http_request_t *r,
    ngx_http_proxy_auth_aws_params_t *params,
    ngx_http_proxy_auth_aws_headers_t *headers, ngx_str_t *request)
{
    u_char    *p;
    size_t     len;
    ngx_str_t  path, args, query, decoded, uri, *names;

    path = *params->uri;
    ngx_str_null(&args);

    if (path.data == NULL || path.len == 0 || path.data[0] != '/') {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "proxy_auth_aws: invalid request URI");
        return NGX_ERROR;
    }

    /* An explicit upstream URI never inherits the client's query string. */

    p = ngx_strlchr(path.data, path.data + path.len, '?');

    if (p) {
        args.data = p + 1;
        args.len = path.data + path.len - args.data;
        path.len = p - path.data;
    }

    if (ngx_http_proxy_auth_aws_canonical_query(r, &args, &query) != NGX_OK) {
        return NGX_ERROR;
    }

    /* Keep slashes, dot segments and valid Unicode byte sequences intact. */

    if (ngx_http_proxy_auth_aws_decode(r, &path, &decoded) != NGX_OK
        || ngx_http_proxy_auth_aws_encode(r, &decoded, &uri, 1) != NGX_OK)
    {
        return NGX_ERROR;
    }

    names = &ngx_http_proxy_auth_aws_signed_headers;
    len = params->method->len + 1 + uri.len + 1 + query.len + 1
          + sizeof("host:") - 1 + params->host->len + 1
          + sizeof("x-amz-content-sha256:") - 1
          + headers->content_sha256.len + 1
          + sizeof("x-amz-date:") - 1 + headers->date.len + 2
          + names->len + 1 + headers->content_sha256.len;

    request->data = ngx_pnalloc(r->pool, len);
    if (request->data == NULL) {
        return NGX_ERROR;
    }

    p = ngx_sprintf(request->data, "%V\n%V\n%V\nhost:%V\n"
                                   "x-amz-content-sha256:%V\n"
                                   "x-amz-date:%V\n\n%V\n%V",
                    params->method, &uri, &query, params->host,
                    &headers->content_sha256, &headers->date, names,
                    &headers->content_sha256);
    request->len = p - request->data;

    ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                  "canonical request is %V", request);

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_auth_aws_canonical_query(ngx_http_request_t *r, ngx_str_t *args,
    ngx_str_t *query)
{
    u_char       *p, *end, *equal, *last, *dst;
    size_t        len;
    ngx_int_t     rc;
    ngx_str_t     raw, key, value;
    ngx_uint_t    i;
    ngx_array_t   params;
    ngx_keyval_t  arg, *kv;

    if (args->len == 0) {
        ngx_str_null(query);
        return NGX_OK;
    }

    if (ngx_array_init(&params, r->pool, 4, sizeof(ngx_keyval_t)) != NGX_OK) {
        return NGX_ERROR;
    }

    p = args->data;
    last = p + args->len;

    while (p < last) {
        end = ngx_strlchr(p, last, '&');
        if (end == NULL) {
            end = last;
        }

        equal = ngx_strlchr(p, end, '=');
        raw.data = p;
        raw.len = (equal ? equal : end) - p;
        p = end < last ? end + 1 : last;

        if (raw.len == 0 && equal == NULL) {
            continue;
        }

        rc = ngx_http_proxy_auth_aws_decode(r, &raw, &key);
        if (rc == NGX_ERROR) {
            return NGX_ERROR;
        }

        if (rc == NGX_DECLINED) {
            continue;
        }

        raw.data = equal ? equal + 1 : end;
        raw.len = end - raw.data;

        rc = ngx_http_proxy_auth_aws_decode(r, &raw, &value);
        if (rc == NGX_ERROR) {
            return NGX_ERROR;
        }

        if (rc == NGX_DECLINED) {
            continue;
        }

        if (ngx_http_proxy_auth_aws_encode(r, &key, &arg.key, 0) != NGX_OK
            || ngx_http_proxy_auth_aws_encode(r, &value, &arg.value, 0)
               != NGX_OK)
        {
            return NGX_ERROR;
        }

        kv = ngx_array_push(&params);
        if (kv == NULL) {
            return NGX_ERROR;
        }

        *kv = arg;
    }

    if (params.nelts == 0) {
        ngx_str_null(query);
        return NGX_OK;
    }

    ngx_qsort(params.elts, (size_t) params.nelts, sizeof(ngx_keyval_t),
              ngx_http_proxy_auth_aws_cmp_args);

    len = 0;
    kv = params.elts;

    for (i = 0; i < params.nelts; i++) {
        if (len > NGX_MAX_SIZE_T_VALUE - 2
            || kv[i].key.len > NGX_MAX_SIZE_T_VALUE - len - 2)
        {
            return NGX_ERROR;
        }

        len += kv[i].key.len + 2;

        if (kv[i].value.len > NGX_MAX_SIZE_T_VALUE - len) {
            return NGX_ERROR;
        }

        len += kv[i].value.len;
    }

    /* The final separator is replaced by the terminating zero. */

    query->data = ngx_pnalloc(r->pool, len);
    if (query->data == NULL) {
        return NGX_ERROR;
    }

    dst = query->data;

    for (i = 0; i < params.nelts; i++) {
        dst = ngx_cpymem(dst, kv[i].key.data, kv[i].key.len);
        *dst++ = '=';
        dst = ngx_cpymem(dst, kv[i].value.data, kv[i].value.len);
        *dst++ = '&';
    }

    query->len = dst - query->data - 1;
    query->data[query->len] = '\0';

    return NGX_OK;
}


static int ngx_libc_cdecl
ngx_http_proxy_auth_aws_cmp_args(const void *one, const void *two)
{
    int                  ret;
    size_t               len;
    const ngx_keyval_t  *first, *second;

    first = (const ngx_keyval_t *) one;
    second = (const ngx_keyval_t *) two;

    len = ngx_min(first->key.len, second->key.len);

    if (len == 0) {
        ret = 0;

    } else {
        ret = ngx_memcmp(first->key.data, second->key.data, len);
    }

    if (ret != 0) {
        return ret;
    }

    if (first->key.len != second->key.len) {
        return first->key.len < second->key.len ? -1 : 1;
    }

    len = ngx_min(first->value.len, second->value.len);
    ret = len ? ngx_memcmp(first->value.data, second->value.data, len) : 0;

    if (ret != 0) {
        return ret;
    }

    if (first->value.len == second->value.len) {
        return 0;
    }

    return first->value.len < second->value.len ? -1 : 1;
}


static ngx_int_t
ngx_http_proxy_auth_aws_decode(ngx_http_request_t *r, ngx_str_t *src,
    ngx_str_t *dst)
{
    u_char    *p, *last, *d;
    ngx_int_t  value;

    if (src->len >= NGX_MAX_SIZE_T_VALUE) {
        return NGX_ERROR;
    }

    dst->data = ngx_pnalloc(r->pool, src->len + 1);
    if (dst->data == NULL) {
        return NGX_ERROR;
    }

    d = dst->data;
    p = src->data;
    last = p + src->len;

    while (p < last) {
        if (*p == '%') {
            if (last - p < 3) {
                return NGX_DECLINED;
            }

            value = ngx_hextoi(p + 1, 2);
            if (value == NGX_ERROR) {
                return NGX_DECLINED;
            }

            *d++ = (u_char) value;
            p += 3;

        } else {
            /* Only a literal plus is a space, not a decoded %2B. */
            *d++ = *p == '+' ? ' ' : *p;
            p++;
        }
    }

    dst->len = d - dst->data;
    *d = '\0';

    return NGX_OK;
}


static size_t
ngx_http_proxy_auth_aws_utf8_sequence(u_char *p, size_t len, ngx_uint_t *valid)
{
    u_char  c;
    size_t  i, n;

    *valid = 0;
    c = p[0];

    if (c < 0x80) {
        *valid = 1;
        return 1;
    }

    if (c >= 0xc2 && c <= 0xdf) {
        n = 2;

    } else if (c >= 0xe0 && c <= 0xef) {
        n = 3;

    } else if (c >= 0xf0 && c <= 0xf4) {
        n = 4;

    } else {
        return 1;
    }

    for (i = 1; i < n; i++) {
        if (i == len || (p[i] & 0xc0) != 0x80) {
            return i;
        }

        if (i == 1
            && ((c == 0xe0 && p[i] < 0xa0)
                || (c == 0xf0 && p[i] < 0x90)
                || (c == 0xf4 && p[i] > 0x8f)))
        {
            return 1;
        }
    }

    /* S3 replaces an encoded surrogate with one U+FFFD in query strings. */

    if (c != 0xed || p[1] < 0xa0) {
        *valid = 1;
    }

    return n;
}


static ngx_int_t
ngx_http_proxy_auth_aws_encode(ngx_http_request_t *r, ngx_str_t *src,
    ngx_str_t *dst, ngx_uint_t path)
{
    u_char     *p, *last, *d, c;
    size_t      i, n;
    ngx_uint_t  valid;

    static u_char  hex[] = "0123456789ABCDEF";

    /* One invalid UTF-8 byte can expand to %EF%BF%BD. */

    if (src->len > (NGX_MAX_SIZE_T_VALUE - 1) / 9) {
        return NGX_ERROR;
    }

    dst->data = ngx_pnalloc(r->pool, src->len * (path ? 3 : 9) + 1);
    if (dst->data == NULL) {
        return NGX_ERROR;
    }

    d = dst->data;
    p = src->data;
    last = p + src->len;

    while (p < last) {
        n = ngx_http_proxy_auth_aws_utf8_sequence(p, last - p, &valid);

        if (path && (!valid || *p == '\0')) {
            return NGX_DECLINED;
        }

        if (!valid) {
            d = ngx_cpymem(d, "%EF%BF%BD", sizeof("%EF%BF%BD") - 1);
            p += n;
            continue;
        }

        for (i = 0; i < n; i++) {
            c = *p++;

            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
                || (c >= '0' && c <= '9') || c == '-' || c == '_'
                || c == '.' || c == '~' || (path && c == '/'))
            {
                *d++ = c;

            } else {
                *d++ = '%';
                *d++ = hex[c >> 4];
                *d++ = hex[c & 0xf];
            }
        }
    }

    dst->len = d - dst->data;
    *d = '\0';

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_auth_aws_hmac(const ngx_str_t *key, const ngx_str_t *data,
    u_char *md)
{
    unsigned int  len;

    if (key->len > INT_MAX) {
        return NGX_ERROR;
    }

    if (HMAC(EVP_sha256(), key->data, (int) key->len, data->data, data->len,
             md, &len)
        == NULL
        || len != SHA256_DIGEST_LENGTH)
    {
        return NGX_ERROR;
    }

    return NGX_OK;
}


static void *
ngx_http_proxy_auth_aws_create_loc_conf(ngx_conf_t *cf)
{
    ngx_http_proxy_auth_aws_loc_conf_t  *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(ngx_http_proxy_auth_aws_loc_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    conf->bypass = NGX_CONF_UNSET_PTR;

#if !(NGX_EXPR)
    conf->enable = NGX_CONF_UNSET;
#if !(NGX_HTTP_PROXY_FILTER)
#if (NGX_HTTP_CACHE)
    conf->convert_head = NGX_CONF_UNSET;
#endif

    conf->host = NGX_CONF_UNSET_PTR;
    conf->uri = NGX_CONF_UNSET_PTR;
#endif
#endif

    return conf;
}


static char *
ngx_http_proxy_auth_aws_merge_loc_conf(ngx_conf_t *cf, void *parent,
    void *child)
{
    ngx_http_proxy_auth_aws_loc_conf_t  *prev = parent;
    ngx_http_proxy_auth_aws_loc_conf_t  *conf = child;

    ngx_conf_merge_ptr_value(conf->bypass, prev->bypass, NULL);

#if (NGX_EXPR)

    if (ngx_conf_merge_expr_flag_value(cf, &conf->enable, prev->enable, 0)
        != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }

#if !(NGX_HTTP_PROXY_FILTER) && (NGX_HTTP_CACHE)
    if (ngx_conf_merge_expr_flag_value(cf, &conf->convert_head,
                                       prev->convert_head, 1)
        != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }
#endif

    if (ngx_conf_merge_expr_str_value(cf, &conf->access_key,
                                      prev->access_key,
                                      ngx_http_proxy_auth_aws_empty)
        != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }

    if (ngx_conf_merge_expr_str_value(cf, &conf->key_scope,
                                      prev->key_scope,
                                      ngx_http_proxy_auth_aws_empty)
        != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }

    if (ngx_conf_merge_expr_str_value(cf, &conf->signing_key,
                                      prev->signing_key,
                                      ngx_http_proxy_auth_aws_empty)
        != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }

    if (ngx_conf_merge_expr_str_value(cf, &conf->secret_key,
                                      prev->secret_key,
                                      ngx_http_proxy_auth_aws_empty)
        != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }

    if (ngx_conf_merge_expr_str_value(cf, &conf->region, prev->region,
                                      ngx_http_proxy_auth_aws_default_region)
        != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }

#if !(NGX_HTTP_PROXY_FILTER)
    if (ngx_conf_merge_expr_ptr_value(cf, &conf->host, prev->host, NULL)
        != NGX_OK
        || ngx_conf_merge_expr_ptr_value(cf, &conf->uri, prev->uri, NULL)
           != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }
#endif

#else

    ngx_conf_merge_value(conf->enable, prev->enable, 0);

#if !(NGX_HTTP_PROXY_FILTER) && (NGX_HTTP_CACHE)
    ngx_conf_merge_value(conf->convert_head, prev->convert_head, 1);
#endif

    ngx_conf_merge_str_value(conf->access_key, prev->access_key, "");
    ngx_conf_merge_str_value(conf->key_scope, prev->key_scope, "");
    ngx_conf_merge_str_value(conf->signing_key, prev->signing_key, "");
    ngx_conf_merge_str_value(conf->secret_key, prev->secret_key, "");
    ngx_conf_merge_str_value(conf->region, prev->region, "us-east-1");

#if !(NGX_HTTP_PROXY_FILTER)
    ngx_conf_merge_ptr_value(conf->host, prev->host, NULL);
    ngx_conf_merge_ptr_value(conf->uri, prev->uri, NULL);
#endif

    if (conf->signing_key.len
        && ngx_http_proxy_auth_aws_decode_key(cf, &conf->signing_key,
                                              &conf->signing_key_decoded)
           != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }

#endif

    return NGX_CONF_OK;
}


#if (NGX_EXPR)

static char *
ngx_http_proxy_auth_aws_set_signing_key(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf)
{
    char                     *rv;
    ngx_str_t                *value, decoded;
    ngx_array_t             **values;
    ngx_conf_expr_str_ctx_t  *ctx;

    value = cf->args->elts;

    if (ngx_http_proxy_auth_aws_decode_key(cf, &value[1], &decoded) != NGX_OK) {
        return NGX_CONF_ERROR;
    }

    rv = ngx_conf_set_conditional_str_slot(cf, cmd, conf);
    if (rv != NGX_CONF_OK) {
        return rv;
    }

    values = (ngx_array_t **) ((u_char *) conf + cmd->offset);
    ctx = ngx_expr_find_ctx(*values, ngx_expr_get_associated_when_id(cf),
                            sizeof(ngx_conf_expr_str_ctx_t),
                            offsetof(ngx_conf_expr_str_ctx_t, expr_id));
    if (ctx == NULL) {
        return NGX_CONF_ERROR;
    }

    ctx->value = decoded;

    return NGX_CONF_OK;
}

#endif


static ngx_int_t
ngx_http_proxy_auth_aws_decode_key(ngx_conf_t *cf, ngx_str_t *key,
    ngx_str_t *decoded)
{
    size_t  size;

    if (key->len > 64) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "proxy_auth_aws_signing_key is too long");
        return NGX_ERROR;
    }

    size = ngx_base64_decoded_length(key->len);
    decoded->data = ngx_pnalloc(cf->pool, size ? size : 1);
    if (decoded->data == NULL) {
        return NGX_ERROR;
    }

    if (ngx_decode_base64(decoded, key) != NGX_OK) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "proxy_auth_aws_signing_key is not a valid "
                           "base64 string");
        return NGX_ERROR;
    }

    return NGX_OK;
}


#if !(NGX_HTTP_PROXY_FILTER)

static ngx_int_t
ngx_http_proxy_auth_aws_add_variables(ngx_conf_t *cf)
{
    ngx_http_variable_t  *var, *v;

    for (v = ngx_http_proxy_auth_aws_vars; v->name.len; v++) {
        var = ngx_http_add_variable(cf, &v->name, v->flags);
        if (var == NULL) {
            return NGX_ERROR;
        }

        var->get_handler = v->get_handler;
        var->data = v->data;
    }

    return NGX_OK;
}

#endif


static ngx_int_t
ngx_http_proxy_auth_aws_init(ngx_conf_t *cf)
{
#if (NGX_HTTP_PROXY_FILTER)
    ngx_http_proxy_filter_pt           *h;
    ngx_http_proxy_filter_main_conf_t  *pmcf;
#else
    ngx_http_handler_pt                *h;
    ngx_http_core_main_conf_t          *cmcf;
#endif
    ngx_http_proxy_auth_aws_header_t   *field;

    for (field = ngx_http_proxy_auth_aws_headers; field->name.len; field++) {
        field->hash = ngx_hash_key(field->name.data, field->name.len);
    }

#if (NGX_HTTP_PROXY_FILTER)

    pmcf = ngx_http_conf_get_module_main_conf(cf,
                                              ngx_http_proxy_filter_module);
    if (pmcf == NULL) {
        return NGX_ERROR;
    }

    h = ngx_array_push(&pmcf->phases[NGX_HTTP_PROXY_REQUEST_FILTER]);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_proxy_auth_aws_request_filter;

#else

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_PRECONTENT_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_proxy_auth_aws_handler;

#endif

    return NGX_OK;
}
