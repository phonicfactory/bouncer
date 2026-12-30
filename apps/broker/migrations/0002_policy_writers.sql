-- Who may write under an allowlist policy, when that isn't the same people who may read.
-- JSON string[]; NULL means allow_write decides for everyone in allowlist_dids.
ALTER TABLE space_policies ADD COLUMN writer_dids TEXT;
