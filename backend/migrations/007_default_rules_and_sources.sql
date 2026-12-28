-- Run with: psql -v local_host=<LOCAL_HOSTNAME>
INSERT INTO detection_rules (name, description, severity, condition_pattern)
SELECT 'Invalid user attempt', 'SSH login attempted against a username that does not exist on this host.',
       'medium', 'ssh_invalid_user event'
 WHERE NOT EXISTS (SELECT 1 FROM detection_rules WHERE name = 'Invalid user attempt');

INSERT INTO detection_rules (name, description, severity, condition_pattern, threshold_window_seconds)
SELECT 'Log Source Silence', 'An enabled log source stopped sending data.', 'critical', 'source silent', 120
 WHERE NOT EXISTS (SELECT 1 FROM detection_rules WHERE name = 'Log Source Silence');

INSERT INTO hosts (hostname, os_type) VALUES (:'local_host', 'linux') ON CONFLICT (hostname) DO NOTHING;

INSERT INTO log_sources (host_id, source_type, display_name, source_kind)
SELECT h.id, v.t, v.n, v.k
  FROM hosts h, (VALUES ('linux_auth', 'Linux auth.log', 'File'),
                        ('honeypot', 'Honeypot Listener', 'Network')) AS v(t, n, k)
 WHERE h.hostname = :'local_host'
   AND NOT EXISTS (SELECT 1 FROM log_sources s WHERE s.source_type = v.t);
