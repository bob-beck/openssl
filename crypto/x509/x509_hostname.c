/*
 * Copyright 2025-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include "crypto/ctype.h"
#include "crypto/x509.h"

static ossl_charset_t ossl_name_charset(int c, ossl_charset_t charset)
{
    if (ossl_isalnum(c))
        return 1;
    if (ossl_isascii(c))
        return charset == OSSL_CHARSET_ASCII
            || charset == OSSL_CHARSET_NONASCII;
    return charset == OSSL_CHARSET_NONASCII;
}

static int is_label_ok(int c, ossl_charset_t charset)
{
    if (!ossl_name_charset(c, charset) && c != '_')
        return 0;
    else
        return c != '.' && c != '-';
}

int ossl_validate_hostname_part(const char *name, size_t len,
    ossl_charset_t charset)
{
    size_t i, part_len;
    char c, prev;

    if (len < 2 || len > 256)
        return 0;

    part_len = 0;
    prev = '\0';
    for (i = 0; i < len; i++) {
        c = name[i];
        if (c == '.') {
            /*
             * Can not start a label with a .
             * unless it is the very first character.
             */
            if (part_len == 0 && i != 0)
                return 0;
            /* Can not end a label with a - */
            if (prev == '-')
                return 0;
            part_len = 0;
        } else {
            /* Can not start a label with a - */
            if (part_len == 0 && c == '-') {
                return 0;
            }
            if (!is_label_ok(c, charset) && c != '-')
                return 0;
            part_len++;
        }
        if (part_len > 63)
            return 0;

        prev = c;
    }
    /* Can not end with a . or a _ */
    if (prev == '.' || prev == '-')
        return 0;

    return 1;
}
