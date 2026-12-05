-- Optional: query the processed port rows with SQL using Amazon Athena.
-- 1. Replace YOUR-BUCKET-NAME below. 2. Run each statement in the Athena console
--    (set a query-results location when Athena asks for one).

CREATE DATABASE IF NOT EXISTS scanpipe;

CREATE EXTERNAL TABLE IF NOT EXISTS scanpipe.ports (
  scan_id   string,
  ip        string,
  hostname  string,
  os        string,
  port      int,
  protocol  string,
  state     string,
  service   string,
  version   string,
  score     double,
  severity  string,
  findings  array<string>
)
ROW FORMAT SERDE 'org.openx.data.jsonserde.JsonSerDe'
LOCATION 's3://YOUR-BUCKET-NAME/processed/ports/';

-- Highest-risk open ports first
SELECT ip, port, service, severity, score
FROM scanpipe.ports
WHERE state = 'open'
ORDER BY score DESC
LIMIT 20;

-- Open ports per severity
SELECT severity, COUNT(*) AS open_ports
FROM scanpipe.ports
WHERE state = 'open'
GROUP BY severity
ORDER BY open_ports DESC;

-- Which services are exposed on the most hosts?
SELECT service, COUNT(DISTINCT ip) AS hosts
FROM scanpipe.ports
WHERE state = 'open'
GROUP BY service
ORDER BY hosts DESC;
