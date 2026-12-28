INSERT INTO detection_rules (name, description, severity, condition_pattern, threshold_count, threshold_window_seconds)
SELECT 'Login success after failures', 'Successful SSH login from an IP that just failed several times. Possible guessed password.',
       'critical', 'correlation', 3, 300
 WHERE NOT EXISTS (SELECT 1 FROM detection_rules WHERE name = 'Login success after failures');
