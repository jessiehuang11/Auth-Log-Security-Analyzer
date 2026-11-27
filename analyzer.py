import re
import csv
import datetime
from collections import Counter

LOG_FILE = "sample_auth.log"
FAIL_THRESHOLD = 3  # 失敗超過 3 次視為疑似暴力破解攻擊

failed_ips = []
success_logins = []

# 使用正規表達式 (Regex) 解析 SSH 登入紀錄
fail_pattern = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)")
success_pattern = re.compile(r"Accepted (\S+) for (\S+) from (\d+\.\d+\.\d+\.\d+)")

with open(LOG_FILE, "r", encoding="utf-8") as f:
    for line in f:
        fail_match = fail_pattern.search(line)
        if fail_match:
            user, ip = fail_match.groups()
            failed_ips.append(ip)
        
        success_match = success_pattern.search(line)
        if success_match:
            method, user, ip = success_match.groups()
            success_logins.append((user, ip, method))

ip_counts = Counter(failed_ips)
now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

print(f"==================================================")
print(f"🛡️  Linux 系統驗證日誌資安稽核報告 ({now})")
print(f"==================================================")
print(f"✅ 成功登入紀錄：共 {len(success_logins)} 筆")
for user, ip, method in success_logins:
    print(f"   - 帳號: {user:<10} | 來源 IP: {ip:<15} | 驗證方式: {method}")

print(f"\n⚠️  登入失敗來源統計 (警戒門檻: >= {FAIL_THRESHOLD} 次)：")
suspicious_ips = []
for ip, count in ip_counts.most_common():
    risk = "🚨 [高風險 - 疑似暴力破解]" if count >= FAIL_THRESHOLD else "ℹ️  [一般輸入錯誤]"
    print(f"   - 來源 IP: {ip:<15} | 失敗次數: {count} 次 -> {risk}")
    if count >= FAIL_THRESHOLD:
        suspicious_ips.append((ip, count))

if suspicious_ips:
    print("\n🔒 建議 MIS 立即執行之防火牆阻擋指令 (UFW)：")
    for ip, _ in suspicious_ips:
        print(f"   sudo ufw deny from {ip} to any")

# 匯出稽核報表 (CSV)
with open("security_audit_report.csv", "w", newline="", encoding="utf-8-sig") as csvfile:
    writer = csv.writer(csvfile)
    writer.writerow(["稽核時間", "可疑來源 IP", "失敗嘗試次數", "風險等級", "建議處置"])
    for ip, count in suspicious_ips:
        writer.writerow([now, ip, count, "高風險 (Brute Force)", f"sudo ufw deny from {ip}"])

print("\n📄 稽核報表已匯出至：security_audit_report.csv")
