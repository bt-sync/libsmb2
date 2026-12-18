/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
   Copyright (C) 2026 by Artiom Morozov <amorozov@resilio.com>

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU Lesser General Public License as published by
   the Free Software Foundation; either version 2.1 of the License, or
   (at your option) any later version.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU Lesser General Public License for more details.

   You should have received a copy of the GNU Lesser General Public License
   along with this program; if not, see <http://www.gnu.org/licenses/>.
*/
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "compat.h"

#include "smb2.h"
#include "libsmb2.h"
#include "smb2-crypto.h"

#include <openssl/core_names.h>
#include <openssl/evp.h>

int smb2_hmac_sha256(const uint8_t *key, size_t key_len,
                     const struct smb2_iovec *iov, int niov,
                     uint8_t digest[SMB2_SHA256_SIZE])
{
        EVP_MAC *mac;
        EVP_MAC_CTX *ctx;
        OSSL_PARAM params[2];
        size_t len = 0;
        int i, rc = -1;

        mac = EVP_MAC_fetch(NULL, OSSL_MAC_NAME_HMAC, NULL);
        if (mac == NULL) {
                return -1;
        }
        ctx = EVP_MAC_CTX_new(mac);
        EVP_MAC_free(mac);
        if (ctx == NULL) {
                return -1;
        }
        params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, "SHA256", 0);
        params[1] = OSSL_PARAM_construct_end();
        if (EVP_MAC_init(ctx, key, key_len, params) != 1) {
                goto out;
        }
        for (i = 0; i < niov; i++) {
                if (iov[i].len && EVP_MAC_update(ctx, iov[i].buf, iov[i].len) != 1) {
                        goto out;
                }
        }
        if (EVP_MAC_final(ctx, digest, &len, SMB2_SHA256_SIZE) == 1 && len == SMB2_SHA256_SIZE) {
                rc = 0;
        }
 out:
        EVP_MAC_CTX_free(ctx);
        return rc;
}

int smb2_sha512(const uint8_t *prefix, size_t prefix_len,
                const struct smb2_iovec *iov, int niov,
                uint8_t digest[SMB2_SHA512_SIZE])
{
        EVP_MD_CTX *ctx;
        unsigned int len = 0;
        int i, rc = -1;

        ctx = EVP_MD_CTX_new();
        if (ctx == NULL) {
                return -1;
        }
        if (EVP_DigestInit_ex(ctx, EVP_sha512(), NULL) != 1 ||
            (prefix_len && EVP_DigestUpdate(ctx, prefix, prefix_len) != 1)) {
                goto out;
        }
        for (i = 0; i < niov; i++) {
                if (iov[i].len && EVP_DigestUpdate(ctx, iov[i].buf, iov[i].len) != 1) {
                        goto out;
                }
        }
        if (EVP_DigestFinal_ex(ctx, digest, &len) == 1 && len == SMB2_SHA512_SIZE) {
                rc = 0;
        }
 out:
        EVP_MD_CTX_free(ctx);
        return rc;
}
