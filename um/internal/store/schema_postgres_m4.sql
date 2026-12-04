-- PostgreSQL schema migration 4: purge guards must be anchored to a consumed confirmation
-- receipt, not to the purge state row itself (contract `13` §3, gate E6.1).
--
-- THE DEFECT THIS FIXES, reproduced against the deployed `umc_runtime` role:
--
-- `purge_ops` is writable by the serving role, and `purge_confirmations` was not consulted by
-- the forensic guards — they only asked "is there a purge op for this event in
-- mapping/finalizing?". A stolen serving credential could therefore manufacture that state:
--
--     INSERT INTO purge_ops(... state='purging' ...);
--     UPDATE purge_ops SET state='mapping';
--     UPDATE purge_ops SET state='finalizing';
--     DELETE FROM node_config_history WHERE event_id = '<any event>';   -- succeeded
--     UPDATE purge_tombstones SET actor=...                             -- succeeded
--
-- and rewrite or erase forensic records it was never authorised to touch. The state machine
-- guard alone did not stop it: walking the machine forward IS the legitimate path.
--
-- The authorising fact is the CONSUMED PURGE RECEIPT (`purge_confirmations`). It is single-use
-- (the atomic `consumed_at IS NULL` UPDATE), bound to one event, one actor and one lifecycle
-- fingerprint, and written by the preview handshake before a purge may start. Requiring
-- `consumed_by_op_id` to name the very op that unlocks the delete means the op had to come from
-- a real preview→confirm, which a forged op row cannot manufacture.
--
-- This migration ONLY re-creates the three guard functions; no data is touched and no column
-- changes. A crash-interrupted purge already has its receipt consumed by its op id, so resume
-- is unaffected.

CREATE OR REPLACE FUNCTION umc_purge_ops_state_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.state <> 'finalizing' THEN
        RETURN NEW;
    END IF;
    IF TG_OP = 'INSERT' THEN
        RAISE EXCEPTION 'a purge cannot START in the finalizing state; it must be reached from mapping'
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF OLD.state NOT IN ('mapping', 'finalizing') THEN
        RAISE EXCEPTION 'purge_ops may enter finalizing only from mapping (was %)', OLD.state
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM purge_confirmations c
        WHERE c.consumed_by_op_id = NEW.op_id
          AND c.event_id = NEW.event_id
          AND c.action = 'event_purge'
          AND c.consumed_at IS NOT NULL
    ) THEN
        RAISE EXCEPTION 'purge % for event % has no consumed confirmation receipt; a purge may only reach finalizing if an operator confirmed a preview for it',
            NEW.op_id, NEW.event_id
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION umc_node_config_history_delete_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM purge_ops p
        JOIN purge_confirmations c
          ON c.consumed_by_op_id = p.op_id
         AND c.event_id = p.event_id
         AND c.action = 'event_purge'
         AND c.consumed_at IS NOT NULL
        WHERE p.event_id = OLD.event_id AND p.state IN ('mapping', 'finalizing')
    ) THEN
        RAISE EXCEPTION 'node_config_history is append-only outside an authorized purge'
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN OLD;
END;
$$;

CREATE OR REPLACE FUNCTION umc_purge_tombstone_update_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM purge_ops p
        JOIN purge_confirmations c
          ON c.consumed_by_op_id = p.op_id
         AND c.event_id = p.event_id
         AND c.action = 'event_purge'
         AND c.consumed_at IS NOT NULL
        WHERE p.event_id = OLD.event_id AND p.state = 'finalizing'
    ) THEN
        RAISE EXCEPTION 'purge_tombstones rows are immutable outside a completing purge'
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END;
$$;