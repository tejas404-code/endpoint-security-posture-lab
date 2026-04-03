import pandas as pd
from pathlib import Path
import matplotlib.pyplot as plt

BASE_DIR = Path(__file__).resolve().parents[1]
df = pd.read_csv(BASE_DIR / "data" / "mock_endpoint_inventory.csv")
OUTPUT_DIR = BASE_DIR / "output"
ASSET_DIR = BASE_DIR / "assets"
OUTPUT_DIR.mkdir(exist_ok=True)
ASSET_DIR.mkdir(exist_ok=True)

summary = pd.DataFrame({
    "metric": ["total_devices","intune_coverage_pct","bitlocker_enabled_pct","defender_enabled_pct","edr_active_pct","mfa_enabled_pct","conditional_access_alignment_pct","secure_ai_ready_pct","avg_risk_score","critical_devices"],
    "value": [len(df), round(df["intune_enrolled"].mean()*100,2), round(df["bitlocker_enabled"].mean()*100,2), round(df["microsoft_defender_enabled"].mean()*100,2), round(df["edr_sensor_active"].mean()*100,2), round(df["mfa_enabled"].mean()*100,2), round(df["conditional_access_aligned"].mean()*100,2), round(df["secure_ai_ready"].mean()*100,2), round(df["risk_score"].mean(),2), int((df["risk_band"]=="Critical").sum())]
})
summary.to_csv(OUTPUT_DIR/"executive_summary.csv", index=False)

critical = df[df["risk_band"].isin(["Critical","High"])].sort_values(by=["risk_score","open_critical_findings","last_patch_age_days"], ascending=False)
critical.to_csv(OUTPUT_DIR/"critical_devices.csv", index=False)

risk_counts = df["risk_band"].value_counts().reindex(["Low","Moderate","High","Critical"]).fillna(0)
dept_risk = df.groupby("department")["risk_score"].mean().sort_values(ascending=False)
coverage = pd.Series({
    "Intune": df["intune_enrolled"].mean()*100,
    "BitLocker": df["bitlocker_enabled"].mean()*100,
    "Defender": df["microsoft_defender_enabled"].mean()*100,
    "EDR": df["edr_sensor_active"].mean()*100,
    "MFA": df["mfa_enabled"].mean()*100,
    "CA Align": df["conditional_access_aligned"].mean()*100
})

fig = plt.figure(figsize=(14,8))
ax1 = fig.add_subplot(2,2,1); risk_counts.plot(kind="bar", ax=ax1); ax1.set_title("Endpoint Risk Distribution"); ax1.set_ylabel("Number of Devices")
ax2 = fig.add_subplot(2,2,2); dept_risk.plot(kind="bar", ax=ax2); ax2.set_title("Average Risk Score by Department"); ax2.set_ylabel("Risk Score")
ax3 = fig.add_subplot(2,2,3); coverage.plot(kind="bar", ax=ax3); ax3.set_title("Security Control Coverage"); ax3.set_ylabel("Coverage %"); ax3.set_ylim(0,100)
top_patch = df.sort_values("last_patch_age_days", ascending=False).head(20)
ax4 = fig.add_subplot(2,2,4); ax4.bar(top_patch["device_id"], top_patch["last_patch_age_days"]); ax4.set_title("Most Stale Devices by Patch Age"); ax4.set_ylabel("Days Since Last Patch"); ax4.tick_params(axis="x", rotation=90)
fig.suptitle("Endpoint Security Posture Dashboard", fontsize=16); fig.tight_layout()
fig.savefig(ASSET_DIR/"dashboard_preview.png", dpi=200, bbox_inches="tight")
print("Done")
