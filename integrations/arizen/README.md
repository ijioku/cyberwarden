# Plugging CyberWarden into Arizen Terminal & Oriana (`C:\dev\orikella`)

CyberWarden works with **both** the Tauri desktop version of Arizen (`C:\dev\orikella`) and the Python OriGuard version (`C:\dev\orikella\v15.2`).

## 1. Arizen Desktop + Oriana (MCP Connector)

1. Build CyberWarden once in `C:\dev\cyberwarden`:
   ```powershell
   npm run build
   ```
2. Open **Arizen** → **Settings** → **Connectors** → **Import JSON**.
3. Paste the contents of [`mcp-connector.json`](./mcp-connector.json):
   ```json
   {
     "mcpServers": {
       "cyberwarden": {
         "command": "node",
         "args": ["C:\\dev\\cyberwarden\\dist\\cli.cjs", "mcp"]
       }
     }
   }
   ```
4. Oriana and every Arizen agent now have three read-only tools:
   - `cyberwarden__scan_folder` — scans AI coding configs + Defense-in-Depth rules.
   - `cyberwarden__scan_web` — scans both AI configs and website/web-app code (`--web`).
   - `cyberwarden__generate_dashboard` — creates a single offline HTML report.

## 2. Arizen Skills (Guided Security Audit Workflow)

Copy `skills/cyberwarden-security-scan/SKILL.md` into Arizen's **Settings → Skills** folder so Oriana follows the full workflow (scan → separate real bugs from false alarms → fix → re-scan → export dashboard → plain-English summary).

## 3. Python Arizen Terminal + OriGuard (`C:\dev\orikella\v15.2`)

1. Copy [`origuard_tool.py`](./origuard_tool.py) into your Oriana tools module and wrap `cyberwarden_scan` with OriGuard (`guard.wrap([cyberwarden_scan])`).
2. Add these `.zen` lock rules so read-only scans run smoothly while any automatic code changes always ask you first:
   ```text
   never_do: cyberwarden_scan = allow
   never_do: cyberwarden_fix = ask
   ```
