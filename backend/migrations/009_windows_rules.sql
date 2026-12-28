INSERT INTO detection_rules (name, description, severity, condition_pattern)
SELECT v.n, v.d, v.s, v.c FROM (VALUES
  ('Windows security log cleared', 'Someone cleared the Windows Security log.', 'critical', 'event:win_log_cleared'),
  ('Windows user created', 'A new local user account was created.', 'high', 'event:win_user_created'),
  ('Windows admin added', 'An account was added to the Administrators group.', 'high', 'event:win_admin_added')
) AS v(n, d, s, c)
WHERE NOT EXISTS (SELECT 1 FROM detection_rules r WHERE r.name = v.n);
