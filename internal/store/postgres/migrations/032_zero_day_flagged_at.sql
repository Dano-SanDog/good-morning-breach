ALTER TABLE stories ADD COLUMN zero_day_at timestamptz;
UPDATE stories SET zero_day_at = created_at WHERE zero_day;
CREATE INDEX stories_zero_day_at_idx ON stories (zero_day_at) WHERE zero_day;
GRANT UPDATE (zero_day_at) ON stories TO gb_app;
