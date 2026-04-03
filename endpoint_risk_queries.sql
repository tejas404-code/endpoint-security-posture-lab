-- Endpoint Security Reporting Queries

SELECT device_id, department, risk_score, risk_band, open_critical_findings, open_high_findings, last_patch_age_days
FROM endpoint_inventory
ORDER BY risk_score DESC
LIMIT 25;

SELECT
    ROUND(AVG(intune_enrolled) * 100, 2) AS intune_coverage_pct,
    ROUND(AVG(bitlocker_enabled) * 100, 2) AS bitlocker_enabled_pct,
    ROUND(AVG(microsoft_defender_enabled) * 100, 2) AS defender_enabled_pct,
    ROUND(AVG(edr_sensor_active) * 100, 2) AS edr_active_pct,
    ROUND(AVG(mfa_enabled) * 100, 2) AS mfa_enabled_pct,
    ROUND(AVG(conditional_access_aligned) * 100, 2) AS conditional_access_alignment_pct
FROM endpoint_inventory;

SELECT department,
       ROUND(AVG(risk_score), 2) AS avg_risk_score,
       SUM(open_critical_findings) AS total_critical_findings,
       SUM(open_high_findings) AS total_high_findings
FROM endpoint_inventory
GROUP BY department
ORDER BY avg_risk_score DESC;
