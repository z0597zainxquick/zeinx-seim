ALTER TABLE detection_rules ADD COLUMN IF NOT EXISTS threshold_count INTEGER;
ALTER TABLE detection_rules ADD COLUMN IF NOT EXISTS threshold_window_seconds INTEGER;
UPDATE detection_rules SET threshold_count = 5, threshold_window_seconds = 60
 WHERE name = 'Failed logon burst';
