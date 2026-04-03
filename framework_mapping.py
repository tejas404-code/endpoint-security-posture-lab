import pandas as pd
from pathlib import Path
BASE_DIR = Path(__file__).resolve().parents[1]
df = pd.read_csv(BASE_DIR / "data" / "mock_endpoint_inventory.csv")
mapping = pd.DataFrame([
    {"control_area":"Endpoint device inventory","technical_signal":"intune_enrolled","nistsf_function":"Identify / Protect","iso_27001_reference":"A.5 Asset management / A.8 technological controls","current_coverage_pct":round(df["intune_enrolled"].mean()*100,2),"recommendation":"Enroll unmanaged devices and enforce standard onboarding."},
    {"control_area":"Disk encryption","technical_signal":"bitlocker_enabled","nistsf_function":"Protect","iso_27001_reference":"A.8.24 use of cryptography","current_coverage_pct":round(df["bitlocker_enabled"].mean()*100,2),"recommendation":"Enforce BitLocker for all Windows endpoints."},
    {"control_area":"Endpoint protection","technical_signal":"microsoft_defender_enabled","nistsf_function":"Protect / Detect","iso_27001_reference":"A.8.7 protection against malware","current_coverage_pct":round(df["microsoft_defender_enabled"].mean()*100,2),"recommendation":"Require Defender on all devices."},
    {"control_area":"EDR telemetry coverage","technical_signal":"edr_sensor_active","nistsf_function":"Detect","iso_27001_reference":"A.8.16 monitoring activities","current_coverage_pct":round(df["edr_sensor_active"].mean()*100,2),"recommendation":"Investigate inactive sensors."},
    {"control_area":"Identity assurance","technical_signal":"mfa_enabled","nistsf_function":"Protect","iso_27001_reference":"A.5.17 authentication information","current_coverage_pct":round(df["mfa_enabled"].mean()*100,2),"recommendation":"Expand MFA coverage and track exceptions."},
    {"control_area":"Conditional access alignment","technical_signal":"conditional_access_aligned","nistsf_function":"Protect","iso_27001_reference":"A.5 access control","current_coverage_pct":round(df["conditional_access_aligned"].mean()*100,2),"recommendation":"Align policy access with device compliance and risk."},
    {"control_area":"Patch and vulnerability hygiene","technical_signal":"last_patch_age_days / highest_cvss","nistsf_function":"Protect / Detect / Respond","iso_27001_reference":"A.8.8 management of technical vulnerabilities","current_coverage_pct":round((df["last_patch_age_days"] <= 30).mean()*100,2),"recommendation":"Set SLA-based remediation targets by severity."},
    {"control_area":"Secure AI readiness","technical_signal":"secure_ai_ready","nistsf_function":"Govern / Protect","iso_27001_reference":"A.5 governance / acceptable use / supplier controls","current_coverage_pct":round(df["secure_ai_ready"].mean()*100,2),"recommendation":"Require compliant endpoints before access to AI tools."},
])
mapping.to_csv(BASE_DIR / "output" / "framework_control_mapping.csv", index=False)
print("Done")
