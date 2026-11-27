# 🛡️ Auth-Log-Security-Analyzer（系統登入日誌資安分析工具）

## 📌 專案背景與目的 (Overview)
在日常 MIS 與資安維運中，伺服器暴露於網路環境常面臨 SSH 暴力破解（Brute Force）攻擊，人工逐行檢視龐大的系統日誌（`auth.log`）效率低落且容易遺漏異常。
本專案使用 Python 搭配正規表達式（Regex）自動化解析系統驗證日誌，快速識別高頻失敗的可疑 IP、自動產出防火牆阻擋指令，並匯出 CSV 稽核報表。

## 🛠️ 使用技術與環境 (Tech Stack & Environment)
* **開發語言：** Python 3.13（純標準函式庫實作，無需額外安裝第三方套件，具備極高跨伺服器部署相容性）
* **核心技術：** Regular Expressions (正規表達式日誌解析), `collections.Counter` (頻率統計), `csv` (稽核報表輸出)
* **資安概念：** Linux `/var/log/auth.log` 結構分析、SSH 暴力破解偵測、UFW 防火牆規則處置

## ⚙️ 核心功能 (Features)
1. **日誌結構化解析：** 自動提取 SSH 登入成功（含密碼與公鑰驗證）與失敗的帳號、來源 IP 資訊。
2. **異常行為門檻偵測：** 統計各 IP 失敗次數，自動標記超過警戒門檻的高風險攻擊來源。
3. **自動化防禦建議：** 針對高風險 IP 自動生成對應的 Linux `ufw deny` 防火牆封鎖指令，縮短事件應變時間（MTTR）。
4. **合規稽核報表：** 自動生成 UTF-8 BOM 編碼之 CSV 報表，可直接用 Excel 開啟供資安週報或稽核留存。

## 🚀 快速開始 (Usage)
1. 下載此專案至本機：
   ```bash
   git clone https://github.com
   ```
2. 執行日誌分析主程式：
   ```bash
   python analyzer.py
   ```

## 📸 執行結果截圖 (Screenshots)
![資安稽核執行畫面](images/audit_demo.png)

## 💡 實作心得與未來優化 (Lessons Learned)
* **零依賴設計思維：** 考量企業正式環境（Production Server）常限制外部套件安裝，本工具刻意僅使用 Python 內建標準庫開發，確保複製到任何 Linux 主機皆可隨開即用。
* **未來規劃：** 預計結合 `fail2ban` 機制實現全自動動態封鎖，並串接 SIEM 日誌管理平台。
