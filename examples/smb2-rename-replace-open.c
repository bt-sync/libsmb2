/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
   Probes how a server handles a rename that replaces an existing file, in
   particular when another client holds the replaced file open. Resilio's SMB
   bridge relies on the answers, so rerun this against every new server or
   Samba version:

     smb2-rename-replace-open smb://[domain;][user@]server[:port]/share/

   It creates rr_dst.bin, rr_src.bin and rr_away.bin in the share root, prints
   one line per scenario, then a summary of the facts the bridge depends on.
   The exit code is 0 when all of them still hold, 1 otherwise.

   Facts checked:
     F1 a replacing rename over a file nobody holds open succeeds
     F2 a replacing rename over a file another client holds open fails with
        STATUS_ACCESS_DENIED and leaves that file intact
     F3 renaming away a file another client holds open while sharing delete
        succeeds, so the old version can still be moved out of the way
     F4 in a related CREATE + SET_INFO(rename) + CLOSE compound, the CLOSE
        succeeds even when the rename fails, so no handle is left open
     F5 a plain rename onto an existing file fails with
        STATUS_OBJECT_NAME_COLLISION
*/

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "smb2.h"
#include "libsmb2.h"
#include "libsmb2-raw.h"

#define DST "rr_dst.bin"
#define SRC "rr_src.bin"
#define AWAY "rr_away.bin"

#define SHARE_RW (SMB2_FILE_SHARE_READ | SMB2_FILE_SHARE_WRITE)
#define SHARE_RWD (SMB2_FILE_SHARE_READ | SMB2_FILE_SHARE_WRITE | SMB2_FILE_SHARE_DELETE)

struct reply {
        int done;
        uint32_t status;
        int want_id;
        smb2_file_id file_id;
};

struct compound {
        struct reply create;
        struct reply rename;
        struct reply close;
};

static void on_reply(struct smb2_context *smb2, int status, void *data,
                     void *priv)
{
        struct reply *r = priv;

        r->done = 1;
        r->status = (uint32_t)status;
        if (status == 0 && data && r->want_id) {
                memcpy(r->file_id,
                       ((struct smb2_create_reply *)data)->file_id,
                       SMB2_FD_SIZE);
        }
}

static int pump(struct smb2_context *smb2, int *done)
{
        while (!*done) {
                struct pollfd pfd;

                pfd.fd = smb2_get_fd(smb2);
                pfd.events = smb2_which_events(smb2);
                pfd.revents = 0;
                if (poll(&pfd, 1, 10000) < 0) {
                        return -1;
                }
                if (smb2_service(smb2, pfd.revents) < 0) {
                        fprintf(stderr, "smb2_service: %s\n",
                                smb2_get_error(smb2));
                        exit(2);
                }
        }
        return 0;
}

static void init_create(struct smb2_create_request *req, const char *name,
                        uint32_t access, uint32_t share, uint32_t disposition)
{
        memset(req, 0, sizeof(*req));
        req->requested_oplock_level = SMB2_OPLOCK_LEVEL_NONE;
        req->impersonation_level = SMB2_IMPERSONATION_IMPERSONATION;
        req->desired_access = access;
        req->share_access = share;
        req->create_disposition = disposition;
        req->create_options = SMB2_FILE_NON_DIRECTORY_FILE;
        req->name = name;
}

static uint32_t create(struct smb2_context *smb2, const char *name,
                       uint32_t access, uint32_t share, uint32_t disposition,
                       smb2_file_id *id)
{
        struct smb2_create_request req;
        struct reply r;

        memset(&r, 0, sizeof(r));
        r.want_id = 1;
        init_create(&req, name, access, share, disposition);
        smb2_queue_pdu(smb2, smb2_cmd_create_async(smb2, &req, on_reply, &r));
        pump(smb2, &r.done);
        if (r.status == 0) {
                memcpy(id, r.file_id, SMB2_FD_SIZE);
        }
        return r.status;
}

static uint32_t close_id(struct smb2_context *smb2, smb2_file_id *id)
{
        struct smb2_close_request req;
        struct reply r;

        memset(&req, 0, sizeof(req));
        memset(&r, 0, sizeof(r));
        memcpy(req.file_id, id, SMB2_FD_SIZE);
        smb2_queue_pdu(smb2, smb2_cmd_close_async(smb2, &req, on_reply, &r));
        pump(smb2, &r.done);
        return r.status;
}

static uint32_t rename_id(struct smb2_context *smb2, smb2_file_id *id,
                          const char *to, int replace)
{
        struct smb2_file_rename_info info;
        struct smb2_set_info_request req;
        struct reply r;

        memset(&info, 0, sizeof(info));
        memset(&req, 0, sizeof(req));
        memset(&r, 0, sizeof(r));
        info.replace_if_exist = (uint8_t)replace;
        info.file_name = (const uint8_t *)to;
        req.info_type = SMB2_0_INFO_FILE;
        req.file_info_class = SMB2_FILE_RENAME_INFORMATION;
        memcpy(req.file_id, id, SMB2_FD_SIZE);
        req.input_data = &info;
        smb2_queue_pdu(smb2, smb2_cmd_set_info_async(smb2, &req, on_reply,
                                                     &r));
        pump(smb2, &r.done);
        return r.status;
}

static uint32_t rename_separately(struct smb2_context *smb2, const char *from,
                                  const char *to, int replace)
{
        smb2_file_id id;
        uint32_t status;

        status = create(smb2, from, SMB2_FILE_READ_ATTRIBUTES | SMB2_DELETE,
                        SHARE_RWD, SMB2_FILE_OPEN, &id);
        if (status != 0) {
                return status;
        }
        status = rename_id(smb2, &id, to, replace);
        close_id(smb2, &id);
        return status;
}

static void rename_compound(struct smb2_context *smb2, const char *from,
                            const char *to, int replace, struct compound *c)
{
        struct smb2_create_request create_req;
        struct smb2_file_rename_info info;
        struct smb2_set_info_request rename_req;
        struct smb2_close_request close_req;
        struct smb2_pdu *head, *pdu;
        int done = 0;

        memset(c, 0, sizeof(*c));
        c->create.want_id = 1;
        init_create(&create_req, from, SMB2_FILE_READ_ATTRIBUTES | SMB2_DELETE,
                    SHARE_RWD, SMB2_FILE_OPEN);
        create_req.create_options = 0;

        memset(&info, 0, sizeof(info));
        info.replace_if_exist = (uint8_t)replace;
        info.file_name = (const uint8_t *)to;
        memset(&rename_req, 0, sizeof(rename_req));
        rename_req.info_type = SMB2_0_INFO_FILE;
        rename_req.file_info_class = SMB2_FILE_RENAME_INFORMATION;
        memcpy(rename_req.file_id, compound_file_id, SMB2_FD_SIZE);
        rename_req.input_data = &info;

        memset(&close_req, 0, sizeof(close_req));
        memcpy(close_req.file_id, compound_file_id, SMB2_FD_SIZE);

        head = smb2_cmd_create_async(smb2, &create_req, on_reply,
                                     &c->create);
        pdu = smb2_cmd_set_info_async(smb2, &rename_req, on_reply,
                                      &c->rename);
        smb2_add_compound_pdu(smb2, head, pdu);
        pdu = smb2_cmd_close_async(smb2, &close_req, on_reply,
                                   &c->close);
        smb2_add_compound_pdu(smb2, head, pdu);
        smb2_queue_pdu(smb2, head);

        while (!done) {
                pump(smb2, &c->close.done);
                done = c->create.done && c->rename.done && c->close.done;
        }
        if (c->create.status == 0 && c->close.status != 0) {
                close_id(smb2, &c->create.file_id);
        }
}

static void write_file(struct smb2_context *smb2, const char *name,
                       const char *content)
{
        struct smb2fh *fh;

        fh = smb2_open(smb2, name, O_WRONLY | O_CREAT | O_TRUNC);
        if (fh == NULL) {
                fprintf(stderr, "create %s: %s\n", name, smb2_get_error(smb2));
                exit(2);
        }
        smb2_write(smb2, fh, (const uint8_t *)content,
                   (uint32_t)strlen(content));
        smb2_close(smb2, fh);
}

static void read_file(struct smb2_context *smb2, const char *name, char *out,
                      size_t size)
{
        struct smb2fh *fh;

        memset(out, 0, size);
        fh = smb2_open(smb2, name, O_RDONLY);
        if (fh == NULL) {
                snprintf(out, size, "<missing>");
                return;
        }
        smb2_read(smb2, fh, (uint8_t *)out, (uint32_t)size - 1);
        smb2_close(smb2, fh);
}

static int open_exclusively(struct smb2_context *smb2, const char *name)
{
        smb2_file_id id;

        if (create(smb2, name, SMB2_FILE_READ_DATA | SMB2_DELETE, 0,
                   SMB2_FILE_OPEN, &id) != 0) {
                return 0;
        }
        close_id(smb2, &id);
        return 1;
}

static struct smb2_context *connect_to(const char *text)
{
        struct smb2_context *smb2;
        struct smb2_url *url;

        smb2 = smb2_init_context();
        if (smb2 == NULL) {
                fprintf(stderr, "Failed to init context\n");
                exit(2);
        }
        url = smb2_parse_url(smb2, text);
        if (url == NULL) {
                fprintf(stderr, "Failed to parse url: %s\n",
                        smb2_get_error(smb2));
                exit(2);
        }
        if (url->domain) {
                smb2_set_domain(smb2, url->domain);
        }
        smb2_set_security_mode(smb2, SMB2_NEGOTIATE_SIGNING_ENABLED);
        if (smb2_connect_share(smb2, url->server, url->share, url->user) != 0) {
                fprintf(stderr, "smb2_connect_share failed. %s\n",
                        smb2_get_error(smb2));
                exit(2);
        }
        smb2_destroy_url(url);
        return smb2;
}

static void cleanup(struct smb2_context *smb2)
{
        smb2_unlink(smb2, DST);
        smb2_unlink(smb2, SRC);
        smb2_unlink(smb2, AWAY);
}

static const char *share_name(uint32_t share)
{
        if (share == SHARE_RWD) {
                return "RWD";
        }
        if (share == SHARE_RW) {
                return "RW";
        }
        return "?";
}

enum method { REPLACE_SEPARATE, REPLACE_COMPOUND, RENAME_AWAY };

static const char *method_name(enum method m)
{
        switch (m) {
        case REPLACE_SEPARATE: return "replace (3 requests)";
        case REPLACE_COMPOUND: return "replace (compound)";
        default: return "rename-away+move-in";
        }
}

struct outcome {
        uint32_t status;
        uint32_t close_status;
        int dst_new;
        int dst_old;
        int src_not_held;
};

static struct outcome scenario(struct smb2_context *us,
                               struct smb2_context *other, enum method m,
                               int held, uint32_t access, uint32_t share)
{
        struct outcome o;
        smb2_file_id hold_id;
        uint32_t hold_status = 0;
        char content[64];
        const char *step = "rename";

        memset(&o, 0, sizeof(o));
        cleanup(us);
        write_file(us, DST, "old");
        write_file(us, SRC, "new");

        if (held) {
                hold_status = create(other, DST, access, share,
                                     SMB2_FILE_OPEN, &hold_id);
        }

        if (m == REPLACE_SEPARATE) {
                o.status = rename_separately(us, SRC, DST, 1);
        } else if (m == REPLACE_COMPOUND) {
                struct compound c;

                rename_compound(us, SRC, DST, 1, &c);
                o.status = c.create.status ? c.create.status
                                           : c.rename.status;
                o.close_status = c.close.status;
        } else {
                o.status = rename_separately(us, DST, AWAY, 0);
                if (o.status == 0) {
                        o.status = rename_separately(us, SRC, DST, 0);
                        step = "move-in";
                } else {
                        step = "away";
                }
        }

        if (held && hold_status == 0) {
                close_id(other, &hold_id);
        }

        read_file(us, DST, content, sizeof(content));
        o.dst_new = strcmp(content, "new") == 0;
        o.dst_old = strcmp(content, "old") == 0;
        o.src_not_held = o.status == 0 || open_exclusively(us, SRC);

        printf("%-22s holder=%-4s access=0x%08x hold=0x%08x -> %s=0x%08x",
               method_name(m), held ? share_name(share) : "none",
               held ? access : 0, hold_status, step, o.status);
        if (m == REPLACE_COMPOUND) {
                printf(" close=0x%08x", o.close_status);
        }
        printf(" dst=\"%s\"\n", content);
        return o;
}

static int fact(const char *name, int holds)
{
        printf("%s %s\n", name, holds ? "OK" : "CHANGED");
        return holds;
}

int main(int argc, char *argv[])
{
        static const uint32_t shares[] = { SHARE_RWD, SHARE_RW };
        static const uint32_t accesses[] = {
                SMB2_FILE_READ_DATA | SMB2_FILE_READ_ATTRIBUTES,
                SMB2_FILE_READ_ATTRIBUTES,
        };
        struct smb2_context *us, *other;
        struct outcome o;
        int f1 = 1, f2 = 1, f3 = 1, f4 = 1, f5 = 1;
        int m, held;
        size_t s, a;
        char content[64];

        if (argc < 2) {
                fprintf(stderr, "Usage: smb2-rename-replace-open "
                        "smb://[domain;][user@]server[:port]/share/\n");
                return 2;
        }

        us = connect_to(argv[1]);
        other = connect_to(argv[1]);

        for (m = REPLACE_SEPARATE; m <= RENAME_AWAY; ++m) {
                o = scenario(us, other, (enum method)m, 0, 0, 0);
                if (m != RENAME_AWAY) {
                        f1 = f1 && o.status == 0 && o.dst_new;
                }
                if (m == REPLACE_COMPOUND) {
                        f4 = f4 && o.close_status == 0;
                }
                for (held = 1, s = 0; s < sizeof(shares) / sizeof(shares[0]); ++s) {
                        for (a = 0; a < sizeof(accesses) / sizeof(accesses[0]); ++a) {
                                o = scenario(us, other, (enum method)m, held,
                                             accesses[a], shares[s]);
                                if (m != RENAME_AWAY) {
                                        f2 = f2 && o.status == SMB2_STATUS_ACCESS_DENIED && o.dst_old;
                                }
                                if (m == REPLACE_COMPOUND) {
                                        f4 = f4 && o.close_status == 0 && o.src_not_held;
                                }
                                if (m == RENAME_AWAY && shares[s] == SHARE_RWD) {
                                        f3 = f3 && o.status == 0 && o.dst_new;
                                }
                        }
                }
        }

        cleanup(us);
        write_file(us, DST, "old");
        write_file(us, SRC, "new");
        o.status = rename_separately(us, SRC, DST, 0);
        read_file(us, DST, content, sizeof(content));
        printf("%-22s holder=none -> rename=0x%08x dst=\"%s\"\n",
               "plain rename", o.status, content);
        f5 = o.status == SMB2_STATUS_OBJECT_NAME_COLLISION &&
             strcmp(content, "old") == 0;
        cleanup(us);

        printf("\n");
        f1 = fact("F1 replace over a file nobody holds open succeeds:", f1);
        f2 = fact("F2 replace over a held file is refused with ACCESS_DENIED, file intact:", f2);
        f3 = fact("F3 rename-away of a file held with delete sharing succeeds:", f3);
        f4 = fact("F4 compound CLOSE succeeds after a failed rename, no handle left:", f4);
        f5 = fact("F5 plain rename onto an existing file fails with OBJECT_NAME_COLLISION:", f5);

        smb2_disconnect_share(other);
        smb2_disconnect_share(us);
        smb2_destroy_context(other);
        smb2_destroy_context(us);
        return f1 && f2 && f3 && f4 && f5 ? 0 : 1;
}
