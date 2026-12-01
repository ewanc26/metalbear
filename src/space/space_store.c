#define _POSIX_C_SOURCE 200809L

#include "metalbear/repo/space_store.h"

#include "metalbear/schema_version.h"
#include "wolfram/spaces/lthash.h"
#include "wolfram/tid.h"

#include <openssl/evp.h>
#include <pthread.h>
#include <sqlite3.h>
#include <stdlib.h>
#include <string.h>

struct metalbear_space_store {
    sqlite3 *db;
    pthread_mutex_t mutex;
};

static const char *SCHEMA =
    "CREATE TABLE IF NOT EXISTS space("
    " uri TEXT PRIMARY KEY, type TEXT NOT NULL,"
    " set_hash BLOB, rev TEXT);"
    "CREATE TABLE IF NOT EXISTS space_record("
    " space TEXT NOT NULL, collection TEXT NOT NULL, rkey TEXT NOT NULL,"
    " cid TEXT NOT NULL, value TEXT NOT NULL,"
    " PRIMARY KEY(space, collection, rkey));";

static bool exec(sqlite3 *db, const char *sql) {
    return sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK;
}

/* Prepare `sql` and bind `count` text parameters; a NULL one binds SQL NULL. */
static sqlite3_stmt *prepare(sqlite3 *db, const char *sql,
                             const char *const *args, int count) {
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) return NULL;
    for (int i = 0; i < count; i++) {
        if (sqlite3_bind_text(stmt, i + 1, args[i], -1, SQLITE_TRANSIENT) !=
            SQLITE_OK) {
            sqlite3_finalize(stmt);
            return NULL;
        }
    }
    return stmt;
}

wf_status metalbear_space_store_open(const char *path,
                                     metalbear_space_store **out) {
    if (!path || !out) return WF_ERR_INVALID_ARG;
    *out = NULL;
    metalbear_space_store *s = calloc(1, sizeof(*s));
    if (!s) return WF_ERR_ALLOC;
    if (pthread_mutex_init(&s->mutex, NULL) != 0) {
        free(s);
        return WF_ERR_INTERNAL;
    }
    /* secure_delete: a deleted private record must not linger in free pages. */
    if (sqlite3_open(path, &s->db) != SQLITE_OK ||
        metalbear_schema_open(s->db, path) != WF_OK ||
        sqlite3_busy_timeout(s->db, 5000) != SQLITE_OK ||
        !exec(s->db, "PRAGMA journal_mode=WAL;PRAGMA secure_delete=ON;") ||
        !exec(s->db, SCHEMA)) {
        metalbear_space_store_free(s);
        return WF_ERR_INTERNAL;
    }
    *out = s;
    return WF_OK;
}

void metalbear_space_store_free(metalbear_space_store *s) {
    if (!s) return;
    sqlite3_close(s->db);
    pthread_mutex_destroy(&s->mutex);
    free(s);
}

static wf_status exists_locked(metalbear_space_store *s, const char *space) {
    sqlite3_stmt *stmt =
        prepare(s->db, "SELECT 1 FROM space WHERE uri=?1", &space, 1);
    if (!stmt) return WF_ERR_INTERNAL;
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (rc == SQLITE_ROW) return WF_OK;
    return rc == SQLITE_DONE ? WF_ERR_NOT_FOUND : WF_ERR_INTERNAL;
}

wf_status metalbear_space_store_exists(metalbear_space_store *s,
                                       const char *space) {
    if (!s || !space) return WF_ERR_INVALID_ARG;
    pthread_mutex_lock(&s->mutex);
    wf_status status = exists_locked(s, space);
    pthread_mutex_unlock(&s->mutex);
    return status;
}

static wf_status run(metalbear_space_store *s, const char *sql,
                     const char *const *args, int count) {
    sqlite3_stmt *stmt = prepare(s->db, sql, args, count);
    if (!stmt) return WF_ERR_INTERNAL;
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE ? WF_OK : WF_ERR_INTERNAL;
}

wf_status metalbear_space_store_create(metalbear_space_store *s,
                                       const char *space, const char *type) {
    if (!s || !space || !type) return WF_ERR_INVALID_ARG;
    pthread_mutex_lock(&s->mutex);
    wf_status status = exists_locked(s, space);
    if (status == WF_OK) {
        status = WF_ERR_CONFLICT;
    } else if (status == WF_ERR_NOT_FOUND) {
        const char *args[] = {space, type};
        status = run(s, "INSERT INTO space(uri,type) VALUES(?1,?2)", args, 2);
    }
    pthread_mutex_unlock(&s->mutex);
    return status;
}

wf_status metalbear_space_store_delete(metalbear_space_store *s,
                                       const char *space) {
    if (!s || !space) return WF_ERR_INVALID_ARG;
    pthread_mutex_lock(&s->mutex);
    wf_status status = exists_locked(s, space);
    if (status == WF_OK && !exec(s->db, "BEGIN IMMEDIATE"))
        status = WF_ERR_INTERNAL;
    else if (status == WF_OK) {
        status = run(s, "DELETE FROM space_record WHERE space=?1", &space, 1);
        if (status == WF_OK)
            status = run(s, "DELETE FROM space WHERE uri=?1", &space, 1);
        if (status == WF_OK && !exec(s->db, "COMMIT")) status = WF_ERR_INTERNAL;
        if (status != WF_OK) exec(s->db, "ROLLBACK");
    }
    pthread_mutex_unlock(&s->mutex);
    return status;
}

/* {"$bytes": base64 (unpadded) of the set hash digest}. */
static cJSON *digest_json(const void *state) {
    wf_space_lthash hash;
    unsigned char digest[WF_SPACE_DIGEST_BYTES];
    unsigned char b64[4 * ((WF_SPACE_DIGEST_BYTES + 2) / 3) + 1];
    memcpy(hash.state, state, sizeof(hash.state));
    if (wf_space_lthash_digest(&hash, digest) != WF_OK) return NULL;
    EVP_EncodeBlock(b64, digest, (int)sizeof(digest));
    b64[strcspn((char *)b64, "=")] = '\0';
    cJSON *out = cJSON_CreateObject();
    if (out) cJSON_AddStringToObject(out, "$bytes", (char *)b64);
    return out;
}

wf_status metalbear_space_store_list(metalbear_space_store *s, const char *type,
                                     const char *cursor, int limit,
                                     cJSON **out) {
    if (!s || !out || limit < 1) return WF_ERR_INVALID_ARG;
    *out = cJSON_CreateArray();
    if (!*out) return WF_ERR_ALLOC;
    pthread_mutex_lock(&s->mutex);
    const char *args[] = {type, cursor};
    sqlite3_stmt *stmt =
        prepare(s->db,
                "SELECT uri, rev, set_hash FROM space"
                " WHERE (?1 IS NULL OR type=?1) AND (?2 IS NULL OR uri>?2)"
                " ORDER BY uri LIMIT ?3",
                args, 2);
    int rc = SQLITE_ERROR;
    if (stmt && sqlite3_bind_int(stmt, 3, limit) == SQLITE_OK) {
        while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
            cJSON *item = cJSON_CreateObject();
            if (!item) break;
            cJSON_AddItemToArray(*out, item);
            cJSON_AddStringToObject(item, "space",
                                    (const char *)sqlite3_column_text(stmt, 0));
            const char *rev = (const char *)sqlite3_column_text(stmt, 1);
            const void *state = sqlite3_column_blob(stmt, 2);
            if (rev && state &&
                sqlite3_column_bytes(stmt, 2) == WF_SPACE_LTHASH_BYTES) {
                cJSON_AddStringToObject(item, "repoRev", rev);
                cJSON_AddItemToObject(item, "data", digest_json(state));
            }
        }
    }
    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&s->mutex);
    if (rc == SQLITE_DONE) return WF_OK;
    cJSON_Delete(*out);
    *out = NULL;
    return WF_ERR_INTERNAL;
}

/* The stored CID of a record; *out stays NULL when there is none. */
static wf_status record_cid_locked(metalbear_space_store *s, const char *space,
                                   const char *collection, const char *rkey,
                                   char **out) {
    const char *args[] = {space, collection, rkey};
    *out = NULL;
    sqlite3_stmt *stmt = prepare(s->db,
                                 "SELECT cid FROM space_record WHERE space=?1"
                                 " AND collection=?2 AND rkey=?3",
                                 args, 3);
    if (!stmt) return WF_ERR_INTERNAL;
    int rc = sqlite3_step(stmt);
    wf_status status =
        rc == SQLITE_ROW || rc == SQLITE_DONE ? WF_OK : WF_ERR_INTERNAL;
    if (rc == SQLITE_ROW) {
        *out = strdup((const char *)sqlite3_column_text(stmt, 0));
        if (!*out) status = WF_ERR_ALLOC;
    }
    sqlite3_finalize(stmt);
    return status;
}

/*
 * Fold one operation into the space's set hash and give the repo a new rev
 * that sorts after the previous one even if the clock has stepped back.
 */
static wf_status advance_locked(metalbear_space_store *s, const char *space,
                                const char *collection, const char *rkey,
                                const char *prev, const char *cid) {
    sqlite3_stmt *stmt = prepare(
        s->db, "SELECT set_hash, rev FROM space WHERE uri=?1", &space, 1);
    if (!stmt) return WF_ERR_INTERNAL;
    wf_space_lthash hash;
    wf_space_lthash_init(&hash);
    char previous[15] = {0};
    int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        const void *state = sqlite3_column_blob(stmt, 0);
        const char *rev = (const char *)sqlite3_column_text(stmt, 1);
        if (state && sqlite3_column_bytes(stmt, 0) == (int)sizeof(hash.state))
            memcpy(hash.state, state, sizeof(hash.state));
        if (rev && strlen(rev) < sizeof(previous)) strcpy(previous, rev);
    }
    sqlite3_finalize(stmt);
    if (rc != SQLITE_ROW) return WF_ERR_INTERNAL;

    wf_status status =
        wf_space_lthash_apply(&hash, collection, rkey, prev, cid);
    char rev[15];
    if (status == WF_OK) status = wf_tid_now(rev);
    if (status == WF_OK && previous[0] && strcmp(rev, previous) <= 0) {
        uint64_t value = 0;
        status = wf_tid_decode(previous, &value);
        if (status == WF_OK) status = wf_tid_encode(value + 1, rev);
    }
    if (status != WF_OK) return status;

    if (sqlite3_prepare_v2(s->db,
                           "UPDATE space SET set_hash=?1, rev=?2 WHERE uri=?3",
                           -1, &stmt, NULL) != SQLITE_OK)
        return WF_ERR_INTERNAL;
    sqlite3_bind_blob(stmt, 1, hash.state, (int)sizeof(hash.state),
                      SQLITE_STATIC);
    sqlite3_bind_text(stmt, 2, rev, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 3, space, -1, SQLITE_STATIC);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE ? WF_OK : WF_ERR_INTERNAL;
}

/* Would storing `added` more bytes in place of this record pass the cap? */
static wf_status check_cap_locked(metalbear_space_store *s, const char *space,
                                  const char *collection, const char *rkey,
                                  size_t added, uint64_t max_bytes) {
    if (!max_bytes) return WF_OK;
    const char *args[] = {space, collection, rkey};
    sqlite3_stmt *stmt = prepare(
        s->db,
        "SELECT COALESCE(SUM(length(CAST(value AS BLOB))),0) FROM space_record"
        " WHERE NOT (space=?1 AND collection=?2 AND rkey=?3)",
        args, 3);
    if (!stmt) return WF_ERR_INTERNAL;
    int rc = sqlite3_step(stmt);
    uint64_t used =
        rc == SQLITE_ROW ? (uint64_t)sqlite3_column_int64(stmt, 0) : 0;
    sqlite3_finalize(stmt);
    if (rc != SQLITE_ROW) return WF_ERR_INTERNAL;
    return used > max_bytes || added > max_bytes - used ? WF_ERR_RATE_LIMIT
                                                        : WF_OK;
}

wf_status
metalbear_space_store_put_record(metalbear_space_store *s, const char *space,
                                 const char *collection, const char *rkey,
                                 const char *cid, const char *record_json,
                                 bool create_only, uint64_t max_bytes) {
    if (!s || !space || !collection || !rkey || !cid || !record_json)
        return WF_ERR_INVALID_ARG;
    pthread_mutex_lock(&s->mutex);
    char *prev = NULL;
    wf_status status = exists_locked(s, space);
    if (status != WF_OK) goto done;
    status = record_cid_locked(s, space, collection, rkey, &prev);
    if (status != WF_OK) goto done;
    if (prev && create_only) {
        status = WF_ERR_CONFLICT;
        goto done;
    }
    /* Putting what is already there is not a new revision. */
    if (prev && strcmp(prev, cid) == 0) goto done;
    status = check_cap_locked(s, space, collection, rkey, strlen(record_json),
                              max_bytes);
    if (status != WF_OK) goto done;
    if (!exec(s->db, "BEGIN IMMEDIATE")) {
        status = WF_ERR_INTERNAL;
        goto done;
    }
    const char *args[] = {space, collection, rkey, cid, record_json};
    status = run(s,
                 "INSERT OR REPLACE INTO space_record"
                 "(space,collection,rkey,cid,value) VALUES(?1,?2,?3,?4,?5)",
                 args, 5);
    if (status == WF_OK)
        status = advance_locked(s, space, collection, rkey, prev, cid);
    if (status == WF_OK && !exec(s->db, "COMMIT")) status = WF_ERR_INTERNAL;
    if (status != WF_OK) exec(s->db, "ROLLBACK");
done:
    free(prev);
    pthread_mutex_unlock(&s->mutex);
    return status;
}

wf_status metalbear_space_store_delete_record(metalbear_space_store *s,
                                              const char *space,
                                              const char *collection,
                                              const char *rkey) {
    if (!s || !space || !collection || !rkey) return WF_ERR_INVALID_ARG;
    pthread_mutex_lock(&s->mutex);
    char *prev = NULL;
    wf_status status = exists_locked(s, space);
    if (status == WF_OK)
        status = record_cid_locked(s, space, collection, rkey, &prev);
    if (status == WF_OK && prev) {
        if (!exec(s->db, "BEGIN IMMEDIATE")) {
            status = WF_ERR_INTERNAL;
        } else {
            const char *args[] = {space, collection, rkey};
            status = run(s,
                         "DELETE FROM space_record WHERE space=?1"
                         " AND collection=?2 AND rkey=?3",
                         args, 3);
            if (status == WF_OK)
                status = advance_locked(s, space, collection, rkey, prev, NULL);
            if (status == WF_OK && !exec(s->db, "COMMIT"))
                status = WF_ERR_INTERNAL;
            if (status != WF_OK) exec(s->db, "ROLLBACK");
        }
    }
    free(prev);
    pthread_mutex_unlock(&s->mutex);
    return status;
}

wf_status metalbear_space_store_get_record(metalbear_space_store *s,
                                           const char *space,
                                           const char *collection,
                                           const char *rkey, char **out_cid,
                                           char **out_record_json) {
    if (!s || !space || !collection || !rkey || !out_cid || !out_record_json)
        return WF_ERR_INVALID_ARG;
    *out_cid = NULL;
    *out_record_json = NULL;
    pthread_mutex_lock(&s->mutex);
    const char *args[] = {space, collection, rkey};
    sqlite3_stmt *stmt =
        prepare(s->db,
                "SELECT cid, value FROM space_record WHERE space=?1"
                " AND collection=?2 AND rkey=?3",
                args, 3);
    wf_status status = WF_ERR_INTERNAL;
    int rc = stmt ? sqlite3_step(stmt) : SQLITE_ERROR;
    if (rc == SQLITE_DONE) {
        status = WF_ERR_NOT_FOUND;
    } else if (rc == SQLITE_ROW) {
        *out_cid = strdup((const char *)sqlite3_column_text(stmt, 0));
        *out_record_json = strdup((const char *)sqlite3_column_text(stmt, 1));
        status = *out_cid && *out_record_json ? WF_OK : WF_ERR_ALLOC;
    }
    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&s->mutex);
    if (status != WF_OK) {
        free(*out_cid);
        free(*out_record_json);
        *out_cid = NULL;
        *out_record_json = NULL;
    }
    return status;
}

wf_status metalbear_space_store_list_records(metalbear_space_store *s,
                                             const char *space,
                                             const char *collection,
                                             const char *after_collection,
                                             const char *after_rkey, int limit,
                                             bool exclude_values, cJSON **out) {
    if (!s || !space || !out || limit < 1) return WF_ERR_INVALID_ARG;
    *out = cJSON_CreateArray();
    if (!*out) return WF_ERR_ALLOC;
    pthread_mutex_lock(&s->mutex);
    const char *args[] = {space, collection, after_collection, after_rkey};
    sqlite3_stmt *stmt = prepare(
        s->db,
        "SELECT collection, rkey, cid, value FROM space_record WHERE space=?1"
        " AND (?2 IS NULL OR collection=?2)"
        " AND (?3 IS NULL OR collection>?3 OR (collection=?3 AND rkey>?4))"
        " ORDER BY collection, rkey LIMIT ?5",
        args, 4);
    int rc = SQLITE_ERROR;
    if (stmt && sqlite3_bind_int(stmt, 5, limit) == SQLITE_OK) {
        static const char *const names[] = {"collection", "rkey", "cid"};
        while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
            cJSON *item = cJSON_CreateObject();
            if (!item) break;
            cJSON_AddItemToArray(*out, item);
            for (int i = 0; i < 3; i++)
                cJSON_AddStringToObject(
                    item, names[i], (const char *)sqlite3_column_text(stmt, i));
            if (!exclude_values)
                cJSON_AddItemToObject(
                    item, "value",
                    cJSON_Parse((const char *)sqlite3_column_text(stmt, 3)));
        }
    }
    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&s->mutex);
    if (rc == SQLITE_DONE) return WF_OK;
    cJSON_Delete(*out);
    *out = NULL;
    return WF_ERR_INTERNAL;
}
