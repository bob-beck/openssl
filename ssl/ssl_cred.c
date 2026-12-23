/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <limits.h>
#include <stddef.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/pool.h>
#include <openssl/posix_time.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include "crypto/ctype.h"
#include "crypto/x509.h"
#include "internal/refcount.h"
#include "internal/ssl_unwrap.h"

#include "ssl_local.h"

SSL_CREDENTIAL *ossl_ssl_credential_new(SSL_CREDENTIAL_TYPE type)
{
    SSL_CREDENTIAL *cred;

    if ((cred = OPENSSL_zalloc(sizeof(*cred))) == NULL)
        return NULL;
    cred->type = type;
    if (!CRYPTO_NEW_REF(&cred->references, 1)) {
        OPENSSL_free(cred);
        return NULL;
    }
    return cred;
}

/*
 * Store the digest and key type NIDs of leaf's signature in *mdnid and
 * *pknid, or NID_undef in both when leaf does not parse or its signature
 * algorithm is not known, and in *is_mtc whether leaf is a Merkle Tree
 * Certificate.  Store leaf's notBefore and notAfter as POSIX times in
 * *not_before and *not_after, or INT64_MAX and INT64_MIN when they cannot be
 * read.  Leaves the error queue as it was.
 */
static void leaf_signature_info(const CRYPTO_BUFFER *leaf, int *mdnid,
    int *pknid, int *is_mtc, int64_t *not_before, int64_t *not_after)
{
    const unsigned char *der = CRYPTO_BUFFER_data(leaf);
    X509 *x;
    struct tm tm;

    ERR_set_mark();
    x = d2i_X509(NULL, &der, (long)CRYPTO_BUFFER_len(leaf));
    *is_mtc = x != NULL && ossl_ssl_cert_is_mtc(x);
    if (x == NULL || !X509_get_signature_info(x, mdnid, pknid, NULL, NULL)) {
        *mdnid = NID_undef;
        *pknid = NID_undef;
    }
    if (x == NULL
        || !ASN1_TIME_to_tm(X509_get0_notBefore(x), &tm)
        || !OPENSSL_tm_to_posix(&tm, not_before)
        || !ASN1_TIME_to_tm(X509_get0_notAfter(x), &tm)
        || !OPENSSL_tm_to_posix(&tm, not_after)) {
        *not_before = INT64_MAX;
        *not_after = INT64_MIN;
    }
    X509_free(x);
    ERR_pop_to_mark();
}

int ossl_ssl_credential_set1_cert_chain(SSL_CREDENTIAL *cred,
    STACK_OF(CRYPTO_BUFFER) *chain)
{
    STACK_OF(CRYPTO_BUFFER) *copy = NULL;
    int i, mdnid = NID_undef, pknid = NID_undef, is_mtc = 0;

    if (chain != NULL) {
        if ((copy = sk_CRYPTO_BUFFER_dup(chain)) == NULL)
            return 0;
        for (i = 0; i < sk_CRYPTO_BUFFER_num(copy); i++) {
            if (!CRYPTO_BUFFER_up_ref(sk_CRYPTO_BUFFER_value(copy, i))) {
                while (--i >= 0)
                    CRYPTO_BUFFER_free(sk_CRYPTO_BUFFER_value(copy, i));
                sk_CRYPTO_BUFFER_free(copy);
                return 0;
            }
        }
        if (sk_CRYPTO_BUFFER_num(copy) > 0)
            leaf_signature_info(sk_CRYPTO_BUFFER_value(copy, 0), &mdnid,
                &pknid, &is_mtc, &cred->leaf_not_before,
                &cred->leaf_not_after);
    }
    sk_CRYPTO_BUFFER_pop_free(cred->chain, CRYPTO_BUFFER_free);
    cred->chain = copy;
    cred->leaf_sig_mdnid = mdnid;
    cred->leaf_sig_pknid = pknid;
    cred->leaf_is_mtc = is_mtc;
    return 1;
}

int ossl_ssl_credential_set1_private_key(SSL_CREDENTIAL *cred, EVP_PKEY *pkey)
{
    if (pkey != NULL && !EVP_PKEY_up_ref(pkey))
        return 0;
    EVP_PKEY_free(cred->pkey);
    cred->pkey = pkey;
    return 1;
}

int ossl_ssl_credential_set1_trust_anchor_id(SSL_CREDENTIAL *cred,
    const uint8_t *id, size_t id_len)
{
    uint8_t *copy = NULL;

    if (id_len != 0 && (copy = OPENSSL_memdup(id, id_len)) == NULL)
        return 0;
    OPENSSL_free(cred->trust_anchor_id);
    cred->trust_anchor_id = copy;
    cred->trust_anchor_id_len = id_len;
    return 1;
}

int ossl_ssl_credential_add1_trust_anchor_group(SSL_CREDENTIAL *cred,
    const uint8_t *pattern, size_t pattern_len)
{
    SSL_TRUST_ANCHOR_PATTERN *groups;
    uint8_t *copy = NULL;

    if (pattern_len != 0
        && (copy = OPENSSL_memdup(pattern, pattern_len)) == NULL)
        return 0;
    groups = OPENSSL_realloc_array(cred->groups, cred->group_count + 1,
        sizeof(*groups));
    if (groups == NULL) {
        OPENSSL_free(copy);
        return 0;
    }
    cred->groups = groups;
    groups[cred->group_count].pattern = copy;
    groups[cred->group_count].pattern_len = pattern_len;
    cred->group_count++;
    return 1;
}

int ossl_ssl_credential_set1_certificate_properties(SSL_CREDENTIAL *cred,
    const uint8_t *props, size_t props_len)
{
    PACKET pkt, list, data;
    int have_last_type = 0;
    unsigned int last_type = 0;

    if (!PACKET_buf_init(&pkt, props, props_len)
        || !PACKET_get_length_prefixed_2(&pkt, &list)
        || PACKET_remaining(&pkt) != 0)
        goto malformed;

    while (PACKET_remaining(&list) > 0) {
        unsigned int type;

        if (!PACKET_get_net_2(&list, &type)
            || !PACKET_get_length_prefixed_2(&list, &data)
            /* Properties must be sorted by type with no duplicates. */
            || (have_last_type && type <= last_type))
            goto malformed;
        have_last_type = 1;
        last_type = type;

        switch (type) {
        case 0: /* trust_anchor_id */
            if (PACKET_remaining(&data) == 0
                || PACKET_remaining(&data) > TLSEXT_TRUST_ANCHOR_ID_MAX_LEN)
                goto malformed;
            if (!ossl_ssl_credential_set1_trust_anchor_id(cred,
                    PACKET_data(&data), PACKET_remaining(&data)))
                return 0;
            break;
        case 1: { /* trust_anchor_groups */
            PACKET patterns, pattern;

            if (!PACKET_get_length_prefixed_2(&data, &patterns)
                || PACKET_remaining(&data) != 0
                || PACKET_remaining(&patterns) == 0)
                goto malformed;
            while (PACKET_remaining(&patterns) > 0) {
                if (!PACKET_get_length_prefixed_1(&patterns, &pattern))
                    goto malformed;
                if (!ossl_ssl_credential_add1_trust_anchor_group(cred,
                        PACKET_data(&pattern), PACKET_remaining(&pattern)))
                    return 0;
            }
            break;
        }
        default:
            /* Unknown property types are ignored but must be well formed. */
            break;
        }
    }

    return 1;

malformed:
    ERR_raise(ERR_LIB_SSL, SSL_R_INVALID_CERTIFICATE_PROPERTY_LIST);
    return 0;
}

/*
 * Remove an encoded base-128 integer from the front of in, leaving its
 * encoding in out (section 5.3.1 of
 * https://datatracker.ietf.org/doc/draft-ietf-tls-trust-anchor-ids-08/).
 * Fails if in is empty, or the integer is not minimally encoded or is
 * truncated.
 */
static int pattern_get_int(PACKET *in, PACKET *out)
{
    const unsigned char *data = PACKET_data(in);
    size_t len = PACKET_remaining(in), i;

    if (len == 0 || data[0] == 0x80)
        return 0;
    for (i = 0; i < len && (data[i] & 0x80) != 0; i++)
        continue;
    if (i == len)
        return 0;
    return PACKET_get_sub_packet(in, out, i + 1);
}

/*
 * Compare two encoded base-128 integers, returning a negative, zero or
 * positive value as a is less than, equal to or greater than b.  A minimal
 * encoding orders by length, then by bytes.
 */
static int pattern_int_cmp(const PACKET *a, const PACKET *b)
{
    if (PACKET_remaining(a) != PACKET_remaining(b))
        return PACKET_remaining(a) < PACKET_remaining(b) ? -1 : 1;
    return memcmp(PACKET_data(a), PACKET_data(b), PACKET_remaining(a));
}

int ossl_ssl_trust_anchor_pattern_contains(const uint8_t *pattern,
    size_t pattern_len, const uint8_t *id, size_t id_len)
{
    PACKET pat, in, v, min, max;
    unsigned int b;

    if (!PACKET_buf_init(&pat, pattern, pattern_len)
        || !PACKET_buf_init(&in, id, id_len))
        return 0;
    while (PACKET_remaining(&in) > 0) {
        if (!pattern_get_int(&in, &v)
            || !pattern_get_int(&pat, &min)
            || pattern_int_cmp(&v, &min) < 0)
            return 0;
        /* A max of infinity is the single byte 0x80. */
        if (PACKET_peek_1(&pat, &b) && b == 0x80 && PACKET_forward(&pat, 1))
            continue;
        if (!pattern_get_int(&pat, &max) || pattern_int_cmp(&max, &v) < 0)
            return 0;
    }
    return PACKET_remaining(&pat) == 0;
}

int ossl_ssl_credential_matches_request(const SSL_CREDENTIAL *cred,
    const uint8_t *ids, size_t ids_len)
{
    PACKET list, id;
    size_t i;

    if (!PACKET_buf_init(&list, ids, ids_len))
        return 0;
    while (PACKET_remaining(&list) > 0) {
        /* The list was validated when it was parsed. */
        if (!PACKET_get_length_prefixed_1(&list, &id))
            return 0;
        if (cred->trust_anchor_id != NULL
            && PACKET_remaining(&id) == cred->trust_anchor_id_len
            && memcmp(PACKET_data(&id), cred->trust_anchor_id,
                   cred->trust_anchor_id_len)
                == 0)
            return 1;
        for (i = 0; i < cred->group_count; i++)
            if (ossl_ssl_trust_anchor_pattern_contains(cred->groups[i].pattern,
                    cred->groups[i].pattern_len, PACKET_data(&id),
                    PACKET_remaining(&id)))
                return 1;
    }

    return 0;
}

SSL_CREDENTIAL *SSL_CREDENTIAL_new_x509(void)
{
    return ossl_ssl_credential_new(SSL_CREDENTIAL_TYPE_X509);
}

/*
 * Check that leaf parses and has a public key that can sign, matching key if
 * key is not NULL.
 */
static int check_leaf(const CRYPTO_BUFFER *leaf, const EVP_PKEY *key)
{
    const unsigned char *der = CRYPTO_BUFFER_data(leaf);
    const unsigned char *end;
    size_t len = CRYPTO_BUFFER_len(leaf);
    X509 *cert;
    const EVP_PKEY *pubkey;
    ASN1_BIT_STRING *usage = NULL;
    int crit, ret = 0;

    if (len == 0 || len > LONG_MAX) {
        ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_INVALID_ARGUMENT);
        return 0;
    }
    end = der + len;
    /* If the leaf does not parse, d2i_X509() queues the reason. */
    if ((cert = d2i_X509(NULL, &der, (long)len)) == NULL)
        return 0;
    if (der != end) {
        ERR_raise(ERR_LIB_SSL, SSL_R_LENGTH_MISMATCH);
        goto err;
    }
    if ((pubkey = X509_get0_pubkey(cert)) == NULL) {
        ERR_raise(ERR_LIB_SSL, SSL_R_UNKNOWN_CERTIFICATE_TYPE);
        goto err;
    }
    /* An EC certificate may be for ECDH only: bit 0 is digitalSignature. */
    if (EVP_PKEY_is_a(pubkey, "EC")) {
        usage = X509_get_ext_d2i(cert, NID_key_usage, &crit, NULL);
        if (usage == NULL ? crit != -1 : !ASN1_BIT_STRING_get_bit(usage, 0)) {
            ERR_raise(ERR_LIB_SSL, SSL_R_UNKNOWN_CERTIFICATE_TYPE);
            goto err;
        }
    }
    ret = key == NULL || X509_check_private_key(cert, key);
err:
    ASN1_BIT_STRING_free(usage);
    X509_free(cert);
    return ret;
}

int SSL_CREDENTIAL_set1_private_key(SSL_CREDENTIAL *cred, const EVP_PKEY *key)
{
    if (cred == NULL || key == NULL) {
        ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }
    if (cred->chain != NULL
        && !check_leaf(sk_CRYPTO_BUFFER_value(cred->chain, 0), key))
        return 0;
    /* The reference count is the only state of key changed. */
    return ossl_ssl_credential_set1_private_key(cred, (EVP_PKEY *)key);
}

int SSL_CREDENTIAL_set1_cert_chain(SSL_CREDENTIAL *cred,
    CRYPTO_BUFFER *const *certs, size_t cert_count)
{
    STACK_OF(CRYPTO_BUFFER) *chain;
    size_t i;
    int ret = 0;

    if (cred == NULL || certs == NULL) {
        ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }
    if (cert_count == 0 || cert_count > INT_MAX) {
        ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_INVALID_ARGUMENT);
        return 0;
    }
    for (i = 0; i < cert_count; i++) {
        if (certs[i] == NULL) {
            ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
            return 0;
        }
    }
    if (!check_leaf(certs[0], cred->pkey))
        return 0;

    if ((chain = sk_CRYPTO_BUFFER_new_reserve(NULL, (int)cert_count)) == NULL)
        return 0;
    for (i = 0; i < cert_count; i++)
        if (sk_CRYPTO_BUFFER_push(chain, certs[i]) <= 0)
            goto err;
    ret = ossl_ssl_credential_set1_cert_chain(cred, chain);
err:
    /* chain borrows the caller's references. */
    sk_CRYPTO_BUFFER_free(chain);
    return ret;
}

int SSL_CREDENTIAL_set1_certificate_properties(SSL_CREDENTIAL *cred,
    const CRYPTO_BUFFER *cert_property_list)
{
    if (cred == NULL || cert_property_list == NULL) {
        ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }
    return ossl_ssl_credential_set1_certificate_properties(cred,
        CRYPTO_BUFFER_data(cert_property_list),
        CRYPTO_BUFFER_len(cert_property_list));
}

int SSL_CREDENTIAL_up_ref(SSL_CREDENTIAL *cred)
{
    int i;

    if (cred == NULL) {
        ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }
    return CRYPTO_UP_REF(&cred->references, &i);
}

SSL_CREDENTIAL *SSL_CREDENTIAL_dup_ref(const SSL_CREDENTIAL *cred)
{
    /* The reference count is the only state changed. */
    SSL_CREDENTIAL *ret = (SSL_CREDENTIAL *)cred;
    int i;

    if (cred == NULL) {
        ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
        return NULL;
    }
    if (!CRYPTO_UP_REF(&ret->references, &i))
        return NULL;
    return ret;
}

void SSL_CREDENTIAL_free(SSL_CREDENTIAL *cred)
{
    int i;
    size_t j;

    if (cred == NULL)
        return;
    CRYPTO_DOWN_REF(&cred->references, &i);
    REF_PRINT_COUNT("SSL_CREDENTIAL", i, cred);
    if (i > 0)
        return;
    REF_ASSERT_ISNT(i < 0);

    sk_CRYPTO_BUFFER_pop_free(cred->chain, CRYPTO_BUFFER_free);
    EVP_PKEY_free(cred->pkey);
    OPENSSL_free(cred->trust_anchor_id);
    for (j = 0; j < cred->group_count; j++)
        OPENSSL_free(cred->groups[j].pattern);
    OPENSSL_free(cred->groups);
    CRYPTO_FREE_REF(&cred->references);
    OPENSSL_free(cred);
}

void SSL_CREDENTIAL_set_check_time_validity(SSL_CREDENTIAL *cred, int check)
{
    if (cred == NULL) {
        ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
        return;
    }
    cred->check_time_validity = check != 0;
}

void SSL_CREDENTIAL_set_must_match_issuer(SSL_CREDENTIAL *cred, int match)
{
    if (cred == NULL) {
        ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
        return;
    }
    cred->must_match_issuer = match != 0;
}

int SSL_CTX_add1_credential(SSL_CTX *ctx, const SSL_CREDENTIAL *cred)
{
    SSL_CREDENTIAL *ref;

    if (ctx == NULL || cred == NULL) {
        ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }
    if (ctx->cert->credentials == NULL
        && (ctx->cert->credentials = sk_SSL_CREDENTIAL_new_null()) == NULL)
        return 0;
    if ((ref = SSL_CREDENTIAL_dup_ref(cred)) == NULL)
        return 0;
    if (sk_SSL_CREDENTIAL_push(ctx->cert->credentials, ref) <= 0) {
        SSL_CREDENTIAL_free(ref);
        ERR_raise(ERR_LIB_SSL, ERR_R_CRYPTO_LIB);
        return 0;
    }
    return 1;
}

STACK_OF(SSL_CREDENTIAL) *ossl_ssl_connection_credentials(SSL_CONNECTION *s)
{
    if (s->ext.sni_credentials != NULL)
        return s->ext.sni_credentials->creds;
    return s->cert->credentials;
}

int SSL_add1_credential(SSL *ssl, const SSL_CREDENTIAL *cred)
{
    SSL_CONNECTION *sc;
    SSL_CREDENTIAL *ref;

    if (ssl == NULL || cred == NULL) {
        ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }
    if ((sc = SSL_CONNECTION_FROM_SSL(ssl)) == NULL)
        return 0;
    if (sc->cert->credentials == NULL
        && (sc->cert->credentials = sk_SSL_CREDENTIAL_new_null()) == NULL)
        return 0;
    if ((ref = SSL_CREDENTIAL_dup_ref(cred)) == NULL)
        return 0;
    if (sk_SSL_CREDENTIAL_push(sc->cert->credentials, ref) <= 0) {
        SSL_CREDENTIAL_free(ref);
        ERR_raise(ERR_LIB_SSL, ERR_R_CRYPTO_LIB);
        return 0;
    }
    return 1;
}

/* The longest dotted name that fits in DNS's 255-octet wire form. */
#define HOSTNAME_MAX_LEN 253

/* An SNI value mapped to a credential list, in a context's tree of them. */
typedef struct sni_entry_st {
    struct ossl_rbt_entry rbe;
    int name_type;
    const uint8_t *value; /* normalised, not NUL-terminated */
    size_t value_len;
    SSL_CREDENTIAL_LIST *list; /* holds a reference, or NULL */
} SNI_ENTRY;

static int sni_entry_cmp(const void *a, const void *b)
{
    const SNI_ENTRY *x = a, *y = b;

    if (x->name_type != y->name_type)
        return x->name_type < y->name_type ? -1 : 1;
    if (x->value_len != y->value_len)
        return x->value_len < y->value_len ? -1 : 1;
    return memcmp(x->value, y->value, x->value_len);
}

static const struct ossl_rbt_type sni_entry_type = {
    sni_entry_cmp, offsetof(SNI_ENTRY, rbe)
};

/* The wildcard count an entry adds to, or NULL for an exact entry. */
static size_t *sni_wildcard_count(SSL_CTX *ctx, const SNI_ENTRY *entry)
{
    if (entry->value_len > 0 && entry->value[0] == '*')
        return &ctx->sni_label_wildcard_count;
    if (entry->value_len > 0 && entry->value[0] == '.')
        return &ctx->sni_subtree_wildcard_count;
    return NULL;
}

/*
 * Fill in key for an SNI value, with the normalised value written to buf,
 * which has room for HOSTNAME_MAX_LEN bytes.  A wildcard value is accepted
 * only if allow_wildcard is set.  Fails if the value cannot be mapped.
 */
static int sni_key(SNI_ENTRY *key, uint8_t *buf, int name_type,
    const uint8_t *sni, size_t sni_len, int allow_wildcard)
{
    const uint8_t *name = sni;
    size_t name_len = sni_len, i;

    if (name_type != TLSEXT_NAMETYPE_host_name || sni_len > HOSTNAME_MAX_LEN)
        return 0;
    /*
     * A wildcard is "*." for one label (RFC 9525 section 6.3), or "." for the
     * name and every name below it, in front of at least two labels.
     */
    if (allow_wildcard && sni_len > 2 && sni[0] == '*' && sni[1] == '.') {
        name += 2;
        name_len -= 2;
        if (memchr(name, '.', name_len) == NULL)
            return 0;
    } else if (allow_wildcard && sni_len > 1 && sni[0] == '.') {
        name += 1;
        name_len -= 1;
        if (memchr(name, '.', name_len) == NULL)
            return 0;
    }
    if ((name_len > 0 && name[0] == '.')
        || !ossl_validate_hostname_part((const char *)name, name_len,
            OSSL_CHARSET_ASCII_ALNUM))
        return 0;
    /* Host names compare case-insensitively in ASCII (RFC 6066 section 3). */
    for (i = 0; i < sni_len; i++)
        buf[i] = (uint8_t)ossl_tolower(sni[i]);
    key->name_type = name_type;
    key->value = buf;
    key->value_len = sni_len;
    return 1;
}

/* A new entry with key's value stored after it, and no list. */
static SNI_ENTRY *sni_entry_new(const SNI_ENTRY *key)
{
    SNI_ENTRY *entry;
    uint8_t *value;

    if ((entry = OPENSSL_zalloc(sizeof(*entry) + key->value_len)) == NULL)
        return NULL;
    value = (uint8_t *)(entry + 1);
    memcpy(value, key->value, key->value_len);
    entry->name_type = key->name_type;
    entry->value = value;
    entry->value_len = key->value_len;
    return entry;
}

static void sni_entry_free(SNI_ENTRY *entry)
{
    if (entry == NULL)
        return;
    ossl_ssl_credential_list_free(entry->list);
    OPENSSL_free(entry);
}

static SSL_CREDENTIAL_LIST *credential_list_new(
    const STACK_OF(SSL_CREDENTIAL) *creds)
{
    SSL_CREDENTIAL_LIST *list;
    int i, num = sk_SSL_CREDENTIAL_num(creds);

    if ((list = OPENSSL_zalloc(sizeof(*list))) == NULL)
        return NULL;
    if (!CRYPTO_NEW_REF(&list->references, 1)) {
        OPENSSL_free(list);
        return NULL;
    }
    if ((list->creds = sk_SSL_CREDENTIAL_new_reserve(NULL, num)) == NULL)
        goto err;
    for (i = 0; i < num; i++) {
        SSL_CREDENTIAL *ref
            = SSL_CREDENTIAL_dup_ref(sk_SSL_CREDENTIAL_value(creds, i));

        if (ref == NULL)
            goto err;
        /* Space was reserved, so the push cannot fail. */
        sk_SSL_CREDENTIAL_push(list->creds, ref);
    }
    return list;
err:
    ossl_ssl_credential_list_free(list);
    return NULL;
}

void ossl_ssl_credential_list_free(SSL_CREDENTIAL_LIST *list)
{
    int i;

    if (list == NULL)
        return;
    CRYPTO_DOWN_REF(&list->references, &i);
    if (i > 0)
        return;
    sk_SSL_CREDENTIAL_pop_free(list->creds, SSL_CREDENTIAL_free);
    CRYPTO_FREE_REF(&list->references);
    OPENSSL_free(list);
}

void ossl_ssl_ctx_free_sni_credentials(SSL_CTX *ctx)
{
    SNI_ENTRY *entry;

    while ((entry = ossl_rbt_root(&sni_entry_type, &ctx->sni_credentials))
        != NULL) {
        ossl_rbt_remove(&sni_entry_type, &ctx->sni_credentials, entry);
        sni_entry_free(entry);
    }
    CRYPTO_THREAD_lock_free(ctx->sni_credentials_lock);
    ctx->sni_credentials_lock = NULL;
}

/*
 * Find the wildcard entry matching key, an exact value.  The entry over the
 * longest suffix wins, and for the same suffix "*." wins over ".".  With
 * SSL_OP_SNI_SUFFIX_EXCLUDES_NAME, "." does not match the whole of key.  The
 * caller holds the lock.
 */
static SNI_ENTRY *sni_find_wildcard(SSL_CTX *ctx, const SNI_ENTRY *key)
{
    uint8_t buf[HOSTNAME_MAX_LEN + 1];
    const uint8_t *name = key->value, *dot;
    size_t len = key->value_len, off = 0, first = 0;
    SNI_ENTRY wild = *key, *found;
    int exclude_name
        = (ctx->options & SSL_OP_SNI_SUFFIX_EXCLUDES_NAME) != 0;

    wild.value = buf;
    if ((dot = memchr(name, '.', len)) != NULL)
        first = (size_t)(dot - name) + 1;
    /* Each suffix, longest first: the whole name, then after each dot. */
    for (;;) {
        if (off == first && off > 0 && ctx->sni_label_wildcard_count > 0) {
            buf[0] = '*';
            buf[1] = '.';
            memcpy(buf + 2, name + off, len - off);
            wild.value_len = 2 + len - off;
            found = ossl_rbt_find(&sni_entry_type, &ctx->sni_credentials,
                &wild);
            if (found != NULL)
                return found;
        }
        if (ctx->sni_subtree_wildcard_count > 0) {
            if (off > 0 || !exclude_name) {
                buf[0] = '.';
                memcpy(buf + 1, name + off, len - off);
                wild.value_len = 1 + len - off;
                found = ossl_rbt_find(&sni_entry_type, &ctx->sni_credentials,
                    &wild);
                if (found != NULL)
                    return found;
            }
        } else if (off >= first) {
            return NULL;
        }
        if ((dot = memchr(name + off, '.', len - off)) == NULL)
            return NULL;
        off = (size_t)(dot - name) + 1;
    }
}

int ossl_ssl_ctx_sni_credentials(SSL_CTX *ctx, int name_type,
    const uint8_t *sni, size_t sni_len, SSL_CREDENTIAL_LIST **out_list)
{
    uint8_t buf[HOSTNAME_MAX_LEN];
    SNI_ENTRY key, *found;
    int ret = 0, i;

    *out_list = NULL;
    /* A value that cannot be mapped is not mapped. */
    if (!sni_key(&key, buf, name_type, sni, sni_len, 0))
        return 1;

    if (!CRYPTO_THREAD_read_lock(ctx->sni_credentials_lock))
        return 0;
    found = ossl_rbt_find(&sni_entry_type, &ctx->sni_credentials, &key);
    if (found == NULL
        && (ctx->sni_label_wildcard_count > 0
            || ctx->sni_subtree_wildcard_count > 0))
        found = sni_find_wildcard(ctx, &key);
    if (found == NULL) {
        ret = 1;
    } else if (CRYPTO_UP_REF(&found->list->references, &i)) {
        *out_list = found->list;
        ret = 1;
    }
    CRYPTO_THREAD_unlock(ctx->sni_credentials_lock);
    return ret;
}

int SSL_CTX_map_sni_to_credentials(SSL_CTX *ctx, int name_type,
    const uint8_t *sni, size_t sni_len,
    const STACK_OF(SSL_CREDENTIAL) *creds)
{
    uint8_t buf[HOSTNAME_MAX_LEN];
    SNI_ENTRY key, *entry;
    size_t *count;
    int ret = 0;

    if (ctx == NULL || sni == NULL || creds == NULL) {
        ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }
    if (sk_SSL_CREDENTIAL_num(creds) <= 0
        || !sni_key(&key, buf, name_type, sni, sni_len, 1)) {
        ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_INVALID_ARGUMENT);
        return 0;
    }
    if ((entry = sni_entry_new(&key)) == NULL)
        return 0;
    if ((entry->list = credential_list_new(creds)) == NULL)
        goto err;

    if (!CRYPTO_THREAD_write_lock(ctx->sni_credentials_lock))
        goto err;
    if (ossl_rbt_insert(&sni_entry_type, &ctx->sni_credentials, entry)
        != NULL) {
        ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_INVALID_ARGUMENT);
    } else {
        if ((count = sni_wildcard_count(ctx, entry)) != NULL)
            (*count)++;
        entry = NULL;
        ret = 1;
    }
    CRYPTO_THREAD_unlock(ctx->sni_credentials_lock);
err:
    sni_entry_free(entry);
    return ret;
}

int SSL_CTX_map_sni_to_sni_credentials(SSL_CTX *ctx, int name_type,
    const uint8_t *sni, size_t sni_len, int existing_name_type,
    const uint8_t *existing_sni, size_t existing_sni_len)
{
    uint8_t buf[HOSTNAME_MAX_LEN], existing_buf[HOSTNAME_MAX_LEN];
    SNI_ENTRY key, existing_key, *entry, *found;
    size_t *count;
    int ret = 0, i;

    if (ctx == NULL || sni == NULL || existing_sni == NULL) {
        ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }
    if (!sni_key(&key, buf, name_type, sni, sni_len, 1)
        || !sni_key(&existing_key, existing_buf, existing_name_type,
            existing_sni, existing_sni_len, 1)) {
        ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_INVALID_ARGUMENT);
        return 0;
    }
    if ((entry = sni_entry_new(&key)) == NULL)
        return 0;

    if (!CRYPTO_THREAD_write_lock(ctx->sni_credentials_lock))
        goto err;
    found = ossl_rbt_find(&sni_entry_type, &ctx->sni_credentials,
        &existing_key);
    if (found == NULL) {
        ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_INVALID_ARGUMENT);
    } else if (CRYPTO_UP_REF(&found->list->references, &i)) {
        entry->list = found->list;
        if (ossl_rbt_insert(&sni_entry_type, &ctx->sni_credentials, entry)
            != NULL) {
            ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_INVALID_ARGUMENT);
        } else {
            if ((count = sni_wildcard_count(ctx, entry)) != NULL)
                (*count)++;
            entry = NULL;
            ret = 1;
        }
    }
    CRYPTO_THREAD_unlock(ctx->sni_credentials_lock);
err:
    sni_entry_free(entry);
    return ret;
}

int SSL_CTX_remap_sni_to_credentials(SSL_CTX *ctx, int name_type,
    const uint8_t *sni, size_t sni_len,
    const STACK_OF(SSL_CREDENTIAL) *creds)
{
    uint8_t buf[HOSTNAME_MAX_LEN];
    SNI_ENTRY key, *found;
    SSL_CREDENTIAL_LIST *new_list, *old_list = NULL;
    int ret = 0;

    if (ctx == NULL || sni == NULL || creds == NULL) {
        ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }
    if (sk_SSL_CREDENTIAL_num(creds) <= 0
        || !sni_key(&key, buf, name_type, sni, sni_len, 1)) {
        ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_INVALID_ARGUMENT);
        return 0;
    }
    if ((new_list = credential_list_new(creds)) == NULL)
        return 0;

    if (!CRYPTO_THREAD_write_lock(ctx->sni_credentials_lock))
        goto err;
    found = ossl_rbt_find(&sni_entry_type, &ctx->sni_credentials, &key);
    if (found == NULL) {
        ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_INVALID_ARGUMENT);
    } else {
        old_list = found->list;
        found->list = new_list;
        new_list = NULL;
        ret = 1;
    }
    CRYPTO_THREAD_unlock(ctx->sni_credentials_lock);
err:
    /* Handshakes still using the old list hold their own references. */
    ossl_ssl_credential_list_free(old_list);
    ossl_ssl_credential_list_free(new_list);
    return ret;
}

int SSL_CTX_unmap_sni(SSL_CTX *ctx, int name_type, const uint8_t *sni,
    size_t sni_len)
{
    uint8_t buf[HOSTNAME_MAX_LEN];
    SNI_ENTRY key, *found;
    size_t *count;

    if (ctx == NULL || sni == NULL) {
        ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }
    if (!sni_key(&key, buf, name_type, sni, sni_len, 1)) {
        ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_INVALID_ARGUMENT);
        return 0;
    }

    if (!CRYPTO_THREAD_write_lock(ctx->sni_credentials_lock))
        return 0;
    found = ossl_rbt_find(&sni_entry_type, &ctx->sni_credentials, &key);
    if (found != NULL) {
        ossl_rbt_remove(&sni_entry_type, &ctx->sni_credentials, found);
        if ((count = sni_wildcard_count(ctx, found)) != NULL)
            (*count)--;
    }
    CRYPTO_THREAD_unlock(ctx->sni_credentials_lock);

    if (found == NULL) {
        ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_INVALID_ARGUMENT);
        return 0;
    }
    sni_entry_free(found);
    return 1;
}

int SSL_CTX_sni_is_mapped(SSL_CTX *ctx, int name_type, const uint8_t *sni,
    size_t sni_len)
{
    uint8_t buf[HOSTNAME_MAX_LEN];
    SNI_ENTRY key;
    int ret;

    if (ctx == NULL || sni == NULL) {
        ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }
    /* A value that cannot be mapped is not mapped. */
    if (!sni_key(&key, buf, name_type, sni, sni_len, 1))
        return 0;

    if (!CRYPTO_THREAD_read_lock(ctx->sni_credentials_lock))
        return 0;
    ret = ossl_rbt_find(&sni_entry_type, &ctx->sni_credentials, &key) != NULL;
    CRYPTO_THREAD_unlock(ctx->sni_credentials_lock);
    return ret;
}

static size_t credential_size(const SSL_CREDENTIAL *cred)
{
    size_t total = 0;
    int i;

    for (i = 0; i < sk_CRYPTO_BUFFER_num(cred->chain); i++)
        total += CRYPTO_BUFFER_len(sk_CRYPTO_BUFFER_value(cred->chain, i));
    return total;
}

int SSL_CREDENTIAL_size_cmp(const SSL_CREDENTIAL *const *a,
    const SSL_CREDENTIAL *const *b)
{
    size_t sa = credential_size(*a);
    size_t sb = credential_size(*b);

    return sa < sb ? -1 : (sa > sb ? 1 : 0);
}

static int is_private_key_pem_name(const char *name)
{
    return strcmp(name, "PRIVATE KEY") == 0
        || strcmp(name, "ENCRYPTED PRIVATE KEY") == 0
        || strcmp(name, "EC PRIVATE KEY") == 0
        || strcmp(name, "RSA PRIVATE KEY") == 0;
}

/*
 * Read the next PEM block from in, counting it in *block.  Returns 1 with the
 * block in *name, *header, *data and *len, 0 at the end of the input, or -1
 * on error.
 */
static int read_pem_block(BIO *in, int *block, char **name, char **header,
    unsigned char **data, long *len)
{
    if (!PEM_read_bio(in, name, header, data, len)) {
        /* A missing start line at this point simply means end of input. */
        if (ERR_GET_REASON(ERR_peek_last_error()) == PEM_R_NO_START_LINE) {
            ERR_clear_error();
            return 0;
        }
        return -1;
    }
    (*block)++;
    return 1;
}

/*
 * Decode the private key in PEM block number block and append it to keys.  An
 * encrypted key is rejected, naming the block in the error data.
 */
static int push_private_key(STACK_OF(EVP_PKEY) *keys, int block,
    const char *name, const char *header, const unsigned char *data, long len)
{
    EVP_PKEY *key;

    /*
     * A PKCS#8 encrypted key, or a traditional key whose headers carry the
     * encryption parameters.
     */
    if (strcmp(name, "ENCRYPTED PRIVATE KEY") == 0 || header[0] != '\0') {
        ERR_raise_data(ERR_LIB_SSL, SSL_R_UNEXPECTED_PEM_BLOCK,
            "PEM block %d", block);
        return 0;
    }
    if ((key = d2i_AutoPrivateKey(NULL, &data, len)) == NULL)
        return 0;
    if (sk_EVP_PKEY_push(keys, key) <= 0) {
        EVP_PKEY_free(key);
        return 0;
    }
    return 1;
}

/* Return the key in keys whose public half is pubkey, or NULL if none. */
static EVP_PKEY *find_key(STACK_OF(EVP_PKEY) *keys, EVP_PKEY *pubkey)
{
    int i;

    for (i = 0; i < sk_EVP_PKEY_num(keys); i++) {
        EVP_PKEY *key = sk_EVP_PKEY_value(keys, i);

        if (EVP_PKEY_eq(pubkey, key) == 1)
            return key;
    }
    return NULL;
}

/*
 * Set the private key of cred to the key, from file_keys or keys, whose public
 * half matches the SubjectPublicKeyInfo of its leaf certificate.  The key is
 * up-referenced.  Returns 0 if the leaf does not parse or no key matches.
 */
static int set_key_for_leaf(SSL_CREDENTIAL *cred,
    STACK_OF(EVP_PKEY) *file_keys, STACK_OF(EVP_PKEY) *keys)
{
    const CRYPTO_BUFFER *leaf = sk_CRYPTO_BUFFER_value(cred->chain, 0);
    const unsigned char *der = CRYPTO_BUFFER_data(leaf);
    X509 *x = d2i_X509(NULL, &der, (long)CRYPTO_BUFFER_len(leaf));
    EVP_PKEY *pubkey, *match = NULL;

    /* If the leaf did not parse, d2i_X509() has queued the reason. */
    if (x == NULL)
        return 0;
    if ((pubkey = X509_get0_pubkey(x)) != NULL
        && (match = find_key(file_keys, pubkey)) == NULL)
        match = find_key(keys, pubkey);
    X509_free(x);
    if (match == NULL) {
        ERR_raise(ERR_LIB_SSL, SSL_R_NO_MATCHING_PRIVATE_KEY);
        return 0;
    }
    return ossl_ssl_credential_set1_private_key(cred, match);
}

/*
 * Assemble one certification path into a credential, without its key, and
 * append it to out.  certs is the leaf-first chain and properties its
 * CERTIFICATE PROPERTIES block.  Returns 0, leaving out unchanged, if the
 * chain is empty or has no property list.
 */
static int append_parsed_credential(STACK_OF(CRYPTO_BUFFER) *certs,
    CRYPTO_BUFFER *properties, STACK_OF(SSL_CREDENTIAL) *out)
{
    SSL_CREDENTIAL *cred;

    /* A path needs both a chain and its property list. */
    if (sk_CRYPTO_BUFFER_num(certs) <= 0 || properties == NULL) {
        ERR_raise(ERR_LIB_SSL, SSL_R_UNEXPECTED_PEM_BLOCK);
        return 0;
    }

    if ((cred = ossl_ssl_credential_new(SSL_CREDENTIAL_TYPE_X509)) == NULL)
        return 0;
    cred->must_match_issuer = 1;

    if (!ossl_ssl_credential_set1_cert_chain(cred, certs)
        || !ossl_ssl_credential_set1_certificate_properties(cred,
            CRYPTO_BUFFER_data(properties), CRYPTO_BUFFER_len(properties))
        || sk_SSL_CREDENTIAL_push(out, cred) <= 0) {
        SSL_CREDENTIAL_free(cred);
        return 0;
    }
    return 1;
}

int SSL_parse_pem_credentials(BIO *in, STACK_OF(EVP_PKEY) *keys,
    STACK_OF(SSL_CREDENTIAL) *out_credentials)
{
    STACK_OF(CRYPTO_BUFFER) *certs = NULL;
    STACK_OF(EVP_PKEY) *file_keys = NULL;
    CRYPTO_BUFFER *properties = NULL;
    int have_path = 0, ret = 0, start, i, block = 0, r;

    if (in == NULL || out_credentials == NULL) {
        ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }

    /* Remember the starting size so a failure leaves out_credentials as is. */
    start = sk_SSL_CREDENTIAL_num(out_credentials);

    if ((certs = sk_CRYPTO_BUFFER_new_null()) == NULL
        || (file_keys = sk_EVP_PKEY_new_null()) == NULL)
        goto err;

    for (;;) {
        char *name = NULL, *header = NULL;
        unsigned char *data = NULL;
        long len = 0;
        int ok = 1;

        if ((r = read_pem_block(in, &block, &name, &header, &data, &len)) == 0)
            break;
        if (r < 0)
            goto err;

        if (strcmp(name, "CERTIFICATE PROPERTIES") == 0) {
            /* A property list begins a new path; append the previous one. */
            if (have_path
                && !append_parsed_credential(certs, properties,
                    out_credentials))
                ok = 0;
            sk_CRYPTO_BUFFER_pop_free(certs, CRYPTO_BUFFER_free);
            CRYPTO_BUFFER_free(properties);
            certs = sk_CRYPTO_BUFFER_new_null();
            properties = CRYPTO_BUFFER_new(data, (size_t)len, NULL);
            have_path = 1;
            if (certs == NULL || properties == NULL)
                ok = 0;
        } else if (strcmp(name, "CERTIFICATE") == 0) {
            CRYPTO_BUFFER *buf = CRYPTO_BUFFER_new(data, (size_t)len, NULL);

            if (buf == NULL || sk_CRYPTO_BUFFER_push(certs, buf) <= 0) {
                CRYPTO_BUFFER_free(buf);
                ok = 0;
            }
            have_path = 1;
        } else if (is_private_key_pem_name(name)) {
            ok = push_private_key(file_keys, block, name, header, data, len);
        }
        /* Any other block is skipped. */

        OPENSSL_free(name);
        OPENSSL_free(header);
        OPENSSL_free(data);
        if (!ok)
            goto err;
    }

    if (have_path
        && !append_parsed_credential(certs, properties, out_credentials))
        goto err;

    /* Every key in the input is read, so a path's key may be anywhere. */
    for (i = start; i < sk_SSL_CREDENTIAL_num(out_credentials); i++)
        if (!set_key_for_leaf(sk_SSL_CREDENTIAL_value(out_credentials, i),
                file_keys, keys))
            goto err;

    ret = 1;
err:
    sk_CRYPTO_BUFFER_pop_free(certs, CRYPTO_BUFFER_free);
    CRYPTO_BUFFER_free(properties);
    sk_EVP_PKEY_pop_free(file_keys, EVP_PKEY_free);
    /* On failure, drop anything this call added to out_credentials. */
    if (!ret) {
        while (sk_SSL_CREDENTIAL_num(out_credentials) > start)
            SSL_CREDENTIAL_free(sk_SSL_CREDENTIAL_pop(out_credentials));
    }
    return ret;
}

int SSL_parse_pem_private_keys(BIO *in, STACK_OF(EVP_PKEY) *out_keys)
{
    int start, ret = 0, block = 0, r;

    if (in == NULL || out_keys == NULL) {
        ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }

    /* Remember the starting size so a failure leaves out_keys unchanged. */
    start = sk_EVP_PKEY_num(out_keys);

    for (;;) {
        char *name = NULL, *header = NULL;
        unsigned char *data = NULL;
        long len = 0;
        int ok = 1;

        if ((r = read_pem_block(in, &block, &name, &header, &data, &len)) == 0)
            break;
        if (r < 0)
            goto err;

        /* Blocks other than private keys are skipped. */
        if (is_private_key_pem_name(name))
            ok = push_private_key(out_keys, block, name, header, data, len);

        OPENSSL_free(name);
        OPENSSL_free(header);
        OPENSSL_free(data);
        if (!ok)
            goto err;
    }

    ret = 1;
err:
    if (!ret) {
        while (sk_EVP_PKEY_num(out_keys) > start)
            EVP_PKEY_free(sk_EVP_PKEY_pop(out_keys));
    }
    return ret;
}
