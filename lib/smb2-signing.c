/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
   Copyright (C) 2018 by Ronnie Sahlberg <ronniesahlberg@gmail.com>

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

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#ifdef HAVE_STDINT_H
#include <stdint.h>
#endif

#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif

#ifdef HAVE_STRING_H
#include <string.h>
#endif

#ifdef STDC_HEADERS
#include <stddef.h>
#endif

#ifdef HAVE_SYS_TYPES_H
#include <sys/types.h>
#endif

#ifdef HAVE_SYS_STAT_H
#include <sys/stat.h>
#endif

#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif

#ifdef HAVE_SYS_UNISTD_H
#include <sys/unistd.h>
#endif

#include "compat.h"

#include "smb2-signing.h"

#include <openssl/core_names.h>
#include <openssl/evp.h>

/*
 * The MAC context is created once per signing key and reinitialised for
 * every PDU: fetching the algorithm and allocating the context each time
 * costs more than the MAC itself on a small PDU.
 */
static EVP_MAC_CTX *smb2_sign_ctx(struct smb2_context *smb2)
{
        EVP_MAC *m;
        EVP_MAC_CTX *ctx;
        OSSL_PARAM params[2];
        int cmac = smb2->dialect > SMB2_VERSION_0210;

        if (smb2->sign_ctx != NULL) {
                return smb2->sign_ctx;
        }
        m = EVP_MAC_fetch(NULL, cmac ? OSSL_MAC_NAME_CMAC : OSSL_MAC_NAME_HMAC, NULL);
        if (m == NULL) {
                return NULL;
        }
        ctx = EVP_MAC_CTX_new(m);
        EVP_MAC_free(m);
        if (ctx == NULL) {
                return NULL;
        }
        params[0] = cmac ?
                OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER, "AES-128-CBC", 0) :
                OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, "SHA256", 0);
        params[1] = OSSL_PARAM_construct_end();
        if (EVP_MAC_init(ctx, smb2->signing_key, SMB2_KEY_SIZE, params) != 1) {
                EVP_MAC_CTX_free(ctx);
                return NULL;
        }
        smb2->sign_ctx = ctx;
        return ctx;
}

static int smb2_openssl_mac(struct smb2_context *smb2, const struct smb2_iovec *iov,
                            size_t niov, uint8_t mac[32])
{
        EVP_MAC_CTX *ctx;
        size_t i, len;

        ctx = smb2_sign_ctx(smb2);
        if (ctx == NULL) {
                return -1;
        }
        /* restarting with a NULL key gives wrong CMACs (OpenSSL 3.5) */
        if (EVP_MAC_init(ctx, smb2->signing_key, SMB2_KEY_SIZE, NULL) != 1) {
                goto err;
        }
        for (i = 0; i < niov; i++) {
                if (iov[i].len && EVP_MAC_update(ctx, iov[i].buf, iov[i].len) != 1) {
                        goto err;
                }
        }
        if (EVP_MAC_final(ctx, mac, &len, 32) != 1) {
                goto err;
        }
        return 0;
 err:
        EVP_MAC_CTX_free(ctx);
        smb2->sign_ctx = NULL;
        return -1;
}

void smb2_crypto_reset(struct smb2_context *smb2)
{
        EVP_MAC_CTX_free(smb2->sign_ctx);
        EVP_CIPHER_CTX_free(smb2->seal_ctx);
        EVP_CIPHER_CTX_free(smb2->unseal_ctx);
        smb2->sign_ctx = NULL;
        smb2->seal_ctx = NULL;
        smb2->unseal_ctx = NULL;
}

int
smb2_calc_signature(struct smb2_context *smb2, uint8_t *signature,
                    struct smb2_iovec *iov, size_t niov)

{
        /* Clear the smb2 header signature field field */
        memset(iov[0].buf + 48, 0, 16);

        {
                uint8_t mac[32];

                if (smb2_openssl_mac(smb2, iov, niov, mac)) {
                        smb2_set_error(smb2, "Failed to calculate the signature");
                        return -1;
                }
                memcpy(&signature[0], mac, SMB2_SIGNATURE_SIZE);
                return 0;
        }
}

int
smb2_pdu_add_signature(struct smb2_context *smb2,
                       struct smb2_pdu *pdu
                       )
{
        struct smb2_header *hdr = NULL;
        uint8_t signature[16] = {0};
        struct smb2_iovec *iov = NULL;
        int niov;

        if (pdu->header.command == SMB2_SESSION_SETUP && !pdu->reauth) {
                /* the first session setup response with ok status
                 * is the first signed message
                 */
                if (pdu->header.status != 0 ||
                                !(pdu->header.flags & SMB2_FLAGS_SERVER_TO_REDIR)) {
                        return 0;
                }
        }
        if (pdu->out.niov < 2) {
                smb2_set_error(smb2, "Too few vectors to sign");
                return -1;
        }
        if (pdu->out.iov[0].len != SMB2_HEADER_SIZE) {
                smb2_set_error(smb2, "First vector is not same size as smb2 "
                               "header");
                return -1;
        }
        if (smb2->session_id == 0) {
                return 0; /* DO NOT sign the PDU if session id is 0 */
        }
        if (smb2->session_key_size == 0) {
                return -1;
        }

        hdr = &pdu->header;

        /* Set the flag before calculating signature */
        iov = &pdu->out.iov[0];
        niov = pdu->out.niov;
        hdr->flags |= SMB2_FLAGS_SIGNED;
        smb2_set_uint32(iov, 16, hdr->flags);

        /* sign the pdu and store the signature in pdu->header.signature
         * if pdu is signed then add SMB2_FLAGS_SIGNED to pdu->header.flags
         */
        if (smb2_calc_signature(smb2, signature, iov, niov) < 0) {
                return -1;
        }

        memcpy(&(hdr->signature[0]), signature, SMB2_SIGNATURE_SIZE);
        memcpy(iov->buf + 48, hdr->signature, 16);

        return 0;
}

int
smb2_pdu_check_signature(struct smb2_context *smb2,
                         struct smb2_pdu *pdu
                         )
{
        return 0;
}
