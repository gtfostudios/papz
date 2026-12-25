# `papz Bridge` — Companion MV3 Browser Extension

Clean-room Manifest V3 extension for Chrome, Chromium, Edge, and Brave that lets `papz` inspect or interact with **only the specific browser tabs you explicitly share** — while preserving your existing logins and enforcing per-tab **Read-Only Locks**.

## Setup (60 seconds)

1. **Start the local authenticated relay**:
   ```bash
   papz relay
   ```
   Copy the one-time 8-character Crockford Base32 pairing code (`XXXX-XXXX`, valid 10 minutes, locked after 5 failed attempts).

2. **Load unpacked in Chrome / Edge / Brave**:
   - Open `chrome://extensions`
   - Enable **Developer mode** (top-right toggle)
   - Click **Load unpacked** and select this `extension/` directory

3. **Pair & Share a Tab**:
   - Click the **papz Bridge** toolbar icon
   - Paste the pairing code and click **Pair & Connect**
   - Navigate to the tab you want your AI agent to inspect and click **Share Read-Only** (blocks clicks/typing/cookies/uploads at both the extension and relay layers) or **Share Interactive**

4. **Connect an MCP client in read-only mode**:
   ```bash
   papz --relay --read-only --allow-domains example.com,*.example.com
   ```
   Click **Revoke All Tabs** in the popup (or Chrome's native debugger banner **Cancel**) at any moment to immediately cut access.
