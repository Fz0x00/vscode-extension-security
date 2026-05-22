# From EDR Logs to MDM Allowlists: Securing VS Code Extensions in the Enterprise

*How to leverage your existing EDR investment, publisher reputation analysis, and Jamf Pro MDM to enforce extension allowlists across VS Code and its derivatives.*

---

## Background: GitHub VS Code Extension Compromise

Recently, GitHub's official VS Code extension publisher account was compromised, and attackers pushed extension updates containing malicious code, affecting a large number of developers. This incident once again exposed the security risks of the VS Code extension supply chain — even verified publishers on Marketplace can become attack vectors due to account takeovers.

VS Code extensions run in a full Node.js environment with zero permission declarations, allowing them to: read and write arbitrary files, spawn child processes, make outbound network requests, access environment variables (including secrets), and load native binaries (`.node`, `.dll`, `.so`, `.dylib`). Once a malicious extension enters the development environment, attackers can steal code, keys, credentials, and other sensitive information.

Facing such threats, I'm sharing a control solution that has been running in production for a year, from EDR log discovery to MDM allowlist enforcement, achieving proactive control rather than reactive response.

## The Four-Step Playbook

Here's a practical, end-to-end approach that leverages tools you likely already have:

```
┌─────────────────┐    ┌──────────────────────┐    ┌──────────────────────┐    ┌─────────────────┐
│  Step 1         │    │  Step 2              │    │  Step 3              │    │  Step 4         │
│  EDR Log        │───→│  Publisher Identity  │───→│  MDM Allowlist       │───→│  Jamf Pro       │
│  Collection     │    │  & Reputation        │    │  Policy Generation   │    │  Deployment     │
└─────────────────┘    └──────────────────────┘    └──────────────────────┘    └─────────────────┘
```

Each step can be implemented with existing tools. Let's walk through them.

---

## Step 1: Discover Installed Extensions via EDR Logs

Your EDR already monitors the three key telemetry sources for extension activity:

### File System Monitoring

Extensions are installed to predictable directories:

| IDE | Extension Directory |
|-----|-------------------|
| VS Code | `~/.vscode/extensions/` |
| Cursor | `~/.cursor/extensions/` |
| Windsurf | `~/.windsurf/extensions/` |
| VSCodium | `~/.vscode-oss/extensions/` |

Each extension follows the `publisher.name-version` naming convention:
```
~/.vscode/extensions/
├── ms-python.python-2024.0.1/
├── dbaeumer.vscode-eslint-2.4.4/
├── esbenp.prettier-vscode-9.10.4/
└── ms-vscode.cpptools-1.19.1/
```

### CrowdStrike Falcon Query (FQL)

```fql
event_simpleName=FileCreated
FilePath=~/.vscode/extensions/* OR FilePath=~/.cursor/extensions/*
| parse field=FilePath "~/.*/extensions/(?<publisher>[^.]+)\.(?<name>[^-]+)-(?<version>[^/]+)"
  as publisher, name, version
| stats count by publisher, name, version, ComputerName
| sort -count
```

### Microsoft Defender for Endpoint (KQL)

```kql
DeviceFileEvents
| where FolderPath has_any (".vscode/extensions", ".cursor/extensions", ".windsurf/extensions")
| parse FolderPath with * "/" Publisher "." Name "-" Version "/"
| summarize Installations = count(), Machines = makeset(DeviceName) by Publisher, Name, Version
| order by Installations desc
```

After running these queries, aggregate and deduplicate the results to produce a complete extension inventory across your organization.

---

## Step 2: Identify Publishers and Assess Trustworthiness

Once you have the extension list, the next question is: **who published these extensions, and can you trust them?**

### Three Publisher Categories

| Category | Identifier | Characteristics | Examples |
|----------|-----------|-----------------|---------|
| **Commercial** | `commercial` | Developed by a company with a domain-backed identity | Microsoft (`ms-vscode`), GitHub (`GitHub`), Red Hat (`redhat`) |
| **Individual** | `individual` | Maintained by an independent developer, often on a personal GitHub account | `dbaeumer` (ESLint), `esbenp` (Prettier) |
| **Foundation** | `foundation` | Maintained by an open-source foundation with public governance | Python Software Foundation, Rust Foundation (`rust-lang`) |

### Assessment Logic

```
Is the publisher verified on Marketplace?
├─ Yes → Check GitHub organization ownership
│   ├─ github.com/<company>/     → commercial
│   ├─ github.com/<foundation>/  → foundation
│   └─ Cannot determine           → commercial (default for known publishers)
└─ No → Check if source code is public
    ├─ github.com/<username>/    → individual
    └─ No public repository       → individual (high risk — no code audit possible)
```

### Using IDEMirror CLI for Reputation Analysis

```bash
idemirror-cli reputation ms-python.python
```

Output:
```
┌──────────────────────────────────────────────────┐
│  Reputation Report: ms-python.python             │
├──────────────────────────────────────────────────┤
│  Overall Score: 92/100  Risk Level: LOW          │
├──────────────────────────────────────────────────┤
│  Publisher Trust: 100/100                        │
│    ✓ Known publisher (ms-python)                 │
│    ✓ Verified account                            │
│    ✓ Account age > 365 days                      │
│  Community Metrics: 85/100                       │
│    Downloads: 100,000,000+                       │
│    Rating: 4.5/5                                 │
│  Code Provenance: 90/100                         │
│    ✓ GitHub repository: github.com/microsoft/vs..│
│    ✓ Repository matches publisher                │
│  Update Patterns: 90/100                         │
│    Update frequency: ~30 days                    │
│    No version jumps detected                     │
└──────────────────────────────────────────────────┘
```

### The Hard Decision

Consider this real-world scenario: an extension with 5 million downloads, maintained by a single developer on a personal GitHub account. The developer hasn't updated it in 8 months. Do you allowlist it?

**Our recommendation**: Treat individual publishers with a higher bar. Require:
1. Public source code repository with active commits
2. No critical-level API usage (child_process, eval, native modules)
3. No version anomalies (sudden version jumps, long dormancy followed by updates)
4. Positive community signals (issues responded to, PRs reviewed)

If an extension doesn't meet these criteria, consider finding a commercial or foundation-backed alternative.

---

## Step 3: Generate MDM Allowlist Policies

VS Code (and its derivatives) support enterprise policies through macOS Configuration Profiles (`.mobileconfig`) deployed via MDM. The key policy is `AllowedExtensions`, which restricts which publishers' extensions can be installed.

### The PayloadType Trap

Here's a common mistake: using the wrong `PayloadType` in your `.mobileconfig`. The `PayloadType` must exactly match the IDE's `darwinBundleIdentifier` — not the `CFBundleIdentifier` from `Info.plist`. If they don't match, the IDE silently ignores the entire profile.

| IDE | PayloadType (darwinBundleIdentifier) | Registered Policies |
|-----|--------------------------------------|-------------------|
| VS Code | `com.microsoft.VSCode` | 25 |
| Cursor | `com.todesktop.230313mzl4w4u92` | 6 |
| Windsurf | `com.exafunction.windsurf` | 14 |
| Trae | `com.trae.app` | 10 |
| Kiro | `dev.kiro.desktop` | 11 |
| Lingma | `com.aliyun.lingma.ide` | 12 |
| CodeBuddy CN | `com.tencent.codebuddycn` | 5 |

> **How did we find these?** Each IDE ships with a `product.json` file containing the `darwinBundleIdentifier`. The registered policy count comes from scanning `workbench.desktop.main.js` for `policy:{name:"..."}` definitions — this is what determines which policy keys actually take effect.

### VS Code mobileconfig Example

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>PayloadContent</key>
    <array>
        <dict>
            <key>PayloadType</key>
            <string>com.microsoft.VSCode</string>
            <!-- Allow only trusted publishers -->
            <key>AllowedExtensions</key>
            <string>{
              "ms-vscode": true,
              "ms-python": true,
              "GitHub": true,
              "redhat": true,
              "golang": true,
              "dbaeumer": true,
              "esbenp": true
            }</string>
            <!-- Disable auto-updates (manage centrally) -->
            <key>UpdateMode</key>
            <string>none</string>
            <!-- Disable AI agent mode by default -->
            <key>ChatAgentMode</key>
            <false/>
            <!-- Minimum telemetry -->
            <key>TelemetryLevel</key>
            <string>off</string>
        </dict>
    </array>
    <key>PayloadType</key>
    <string>Configuration</string>
    <key>PayloadDisplayName</key>
    <string>VS Code Enterprise Policy</string>
</dict>
</plist>
```

---

## Step 4: Deploy via Jamf Pro

### Deployment Steps

1. **Upload the `.mobileconfig`** to Jamf Pro as a Custom Configuration Profile
2. **Set the scope** to your developer endpoints (or a pilot group first)
3. **Deploy** — Jamf Pro pushes the profile to enrolled Macs
4. **Verify** — the profile writes to `/Library/Managed Preferences/{darwinBundleIdentifier}.plist`

### Verification

From the terminal:
```bash
idemirror-cli policy-check --through-vscode --variant vscode
```

Output:
```
┌──────────────────────────────────────────────────────┐
│  VSCode Policy Inspection (via CFPreferences)        │
├──────────────────────────────────────────────────────┤
│  Source: macOS CFPreferences API                     │
│  IDE: Visual Studio Code v1.99.0                     │
│  Active Policies: 4                                  │
├──────────────────────────────────────────────────────┤
│  ✅ Active Managed Policies                          │
│  AllowedExtensions     {"ms-vscode":true,...}        │
│  UpdateMode            none                          │
│  ChatAgentMode         ❌ Disabled (false)           │
│  TelemetryLevel        off                           │
└──────────────────────────────────────────────────────┘
```

Or from within VS Code: `Cmd+Shift+P` → `Developer: Policy Diagnostics` generates a full policy status report.

### Handling Policy Conflicts

If a user has conflicting values in their `settings.json`, the MDM policy always wins — but it's good practice to detect and clean up these conflicts:

```bash
idemirror-cli policy-check --through-vscode --variant vscode
# Shows "⚠️ Policy vs User Setting Conflicts" section if any exist
```

### Ongoing Operations

When a developer requests a new extension:
1. Run `idemirror-cli reputation <extension-id>` to assess trust
2. Run `idemirror-cli analyze <extension-id>` for full security analysis
3. If approved, add the publisher to `AllowedExtensions` in the mobileconfig
4. Update the Jamf Pro profile — changes propagate automatically

---

## From Reactive to Proactive

VS Code extension security is not a "nice to have" — it's a "must have." Every extension is essentially a Node.js application running on your developers' machines with full system access, and the Marketplace's review process provides a false sense of security.

The four-step playbook outlined here — EDR discovery, publisher assessment, MDM policy generation, and Jamf Pro deployment — transforms your security posture from "reactive" (discover malicious extension → ask developers to uninstall → hope they comply) to "proactive" (only allowlisted extensions can be installed, period).

**Start small**: Use your EDR to inventory what's installed today. You'll likely be surprised by what you find.

---

*IDEMirror is an open-source toolchain for VS Code extension supply chain security, including CLI analysis tools and a policy generator. Learn more at [github.com/fz0x1/IDEmirror](https://github.com/fz0x1/IDEmirror).*
