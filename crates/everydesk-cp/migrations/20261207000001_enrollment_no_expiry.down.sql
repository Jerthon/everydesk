ALTER TABLE devices DROP COLUMN label;
ALTER TABLE enrollment_tokens DROP COLUMN label;
UPDATE enrollment_tokens SET expires_at = created_at + interval '24 hours' WHERE expires_at IS NULL;
ALTER TABLE enrollment_tokens ALTER COLUMN expires_at SET NOT NULL;
