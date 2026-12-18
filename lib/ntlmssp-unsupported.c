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
 * This libsmb2 has no NTLMSSP of its own: clients authenticate with Kerberos
 * (libkrb5 or SSPI, whose Negotiate package can still use the system's NTLM).
 * The calls are kept for the server code, which fails NTLMSSP logons.
 */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "compat.h"

#include "smb2.h"
#include "libsmb2.h"
#include "libsmb2-private.h"
#include "ntlmssp.h"

struct auth_data *
ntlmssp_init_context(const char *user,
                     const char *password,
                     const char *domain,
                     const char *workstation,
                     const char *client_challenge)
{
        return NULL;
}

void
ntlmssp_destroy_context(struct auth_data *auth)
{
}

void
ntlmssp_set_spnego_wrapping(struct auth_data *auth, int wrap)
{
}

int
ntlmssp_set_spnego_mech_types(struct auth_data *auth, const uint8_t *mech_types,
                              int len, int counter_proposed)
{
        return -1;
}

int
ntlmssp_get_spnego_wrapping(struct auth_data *auth)
{
        return 0;
}

int
ntlmssp_get_message_type(struct smb2_context *smb2,
                      uint8_t *ntlmssp_buffer, int len,
                      int suppress_errors,
                      uint32_t *message_type,
                      uint8_t **ntlmssp_ptr, int *ntlmssp_len,
                      int *is_wrapped)
{
        if (!suppress_errors) {
                smb2_set_error(smb2, "NTLMSSP is not supported");
        }
        return -1;
}

int
ntlmssp_generate_blob(struct smb2_server *server, struct smb2_context *smb2, time_t t,
                      struct auth_data *auth_data,
                      unsigned char *input_buf, int input_len,
                      unsigned char **output_buf, uint16_t *output_len)
{
        smb2_set_error(smb2, "NTLMSSP is not supported");
        return -1;
}

int
ntlmssp_authenticate_blob(struct smb2_server *server, struct smb2_context *smb2,
                      struct auth_data *auth_data,
                      unsigned char *input_buf, int input_len)
{
        smb2_set_error(smb2, "NTLMSSP is not supported");
        return -1;
}

int
ntlmssp_get_authenticated(struct auth_data *auth)
{
        return 0;
}

int
ntlmssp_get_session_key(struct auth_data *auth, uint8_t **key, uint8_t *key_size)
{
        return -1;
}
