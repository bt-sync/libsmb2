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
/*
 * Hashes libsmb2 needs outside signing and sealing, from OpenSSL's libcrypto.
 */
#ifndef _SMB2_CRYPTO_H_
#define _SMB2_CRYPTO_H_

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SMB2_SHA256_SIZE 32
#define SMB2_SHA512_SIZE 64

struct smb2_iovec;

int smb2_hmac_sha256(const uint8_t *key, size_t key_len,
                     const struct smb2_iovec *iov, int niov,
                     uint8_t digest[SMB2_SHA256_SIZE]);

int smb2_sha512(const uint8_t *prefix, size_t prefix_len,
                const struct smb2_iovec *iov, int niov,
                uint8_t digest[SMB2_SHA512_SIZE]);

#ifdef __cplusplus
}
#endif

#endif /* _SMB2_CRYPTO_H_ */
