-- Photon's room DAG tables (see `matrix_sdk_base::event_cache::store::photon`).
--
-- Room ids, event ids and state slots are hashed keys; the records themselves
-- are encoded (possibly encrypted) JSON. Times stay plaintext, since queries
-- range over and order by them; they compare byte-wise (BINARY collation).

-- One `PhotonEvent` per event.
CREATE TABLE "photon_events" (
    "room_id" BLOB NOT NULL,
    "event_id" BLOB NOT NULL,
    "time" TEXT NOT NULL COLLATE BINARY,
    -- `PhotonEvent::is_accepted_state`, for the partial index below.
    "accepted_state" INTEGER NOT NULL,
    -- The encoded `PhotonEvent`.
    "content" BLOB NOT NULL,

    PRIMARY KEY (room_id, event_id)
)
WITHOUT ROWID;

CREATE INDEX "photon_events_time_idx" ON "photon_events" ("room_id", "time");
CREATE INDEX "photon_events_accepted_state_time_idx" ON "photon_events" ("room_id", "time")
    WHERE accepted_state = 1;

-- The temporal state table: one `PhotonStateRow` per interval.
CREATE TABLE "photon_state" (
    "room_id" BLOB NOT NULL,
    "event_type" BLOB NOT NULL,
    "state_key" BLOB NOT NULL,
    "start_time" TEXT NOT NULL COLLATE BINARY,
    -- `NULL` while the slot is still held.
    "end_time" TEXT COLLATE BINARY,
    -- The encoded `PhotonStateRow`.
    "content" BLOB NOT NULL,

    PRIMARY KEY (room_id, event_type, state_key, start_time)
)
WITHOUT ROWID;

CREATE INDEX "photon_state_start_idx" ON "photon_state" ("room_id", "start_time");

-- The opaque per-room value.
CREATE TABLE "photon_rooms" (
    "room_id" BLOB NOT NULL PRIMARY KEY,
    -- The encoded value.
    "content" BLOB NOT NULL
)
WITHOUT ROWID;
