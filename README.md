# REA Analyzer Skill

High-level REA (Reverse Engineering Analysis) workflows for binaries, mobile apps, network captures, and web artifacts.

## Installation

```bash
# Already installed at ~/.opencode/skill/rea-analyzer/
# Add to PATH for direct CLI usage:
export PATH="$HOME/.opencode/skill/rea-analyzer:$PATH"
```

## Usage

### As CLI Tool
```bash
# Analyze APK
rea.sh analyze apk app.apk --manifest --libs --strings

# Download & analyze BandLab
rea.sh download-bandlab --version 10.52.0

# Analyze binary
rea.sh analyze binary /bin/ls --functions --xrefs 0x401000

# Network capture
rea.sh analyze pcap capture.pcap --endpoints --filter "websocket"

# Check REA status
rea.sh session-status
```

### As OpenCode Skill
```bash
# In OpenCode session
/skill rea-analyzer
# or
rea analyze apk app.apk --manifest
```

### As MCP Tool (Programmatic)
```javascript
// Via OpenCode MCP
await tools.rea_analyze({
  target: "apk",
  path: "/path/to/app.apk",
  options: { manifest: true, libs: true, strings: true }
})
```

## Commands Reference

| Command | Description |
|---------|-------------|
| `analyze apk` | Android APK analysis |
| `analyze ipa` | iOS IPA analysis |
| `analyze binary` | ELF/PE/Mach-O/raw binary analysis |
| `analyze pcap` | Network capture (PCAP) analysis |
| `analyze asar` | Electron/ASAR archive analysis |
| `analyze wasm` | WebAssembly module analysis |
| `download-bandlab` | Download BandLab APK from mirror |
| `session-status` | Show REA session status |
| `providers` | List available analysis providers |
| `close` | Close analysis session |

## BandLab-Specific Workflow

```bash
# 1. Download latest BandLab APK
rea.sh download-bandlab

# 2. Extract manifest & permissions
rea.sh analyze apk ~/rea-output/bandlab-latest-arm64-v8a.apk --manifest

# 3. Analyze native audio libraries (.so files)
rea.sh analyze apk ~/rea-output/bandlab-latest-arm64-v8a.apk --libs

# 4. Decompile key classes (auth, audio engine, collab)
rea.sh analyze apk ~/rea-output/bandlab-latest-arm64-v8a.apk --decompile

# 5. Capture network traffic during login/collab, then analyze
rea.sh analyze pcap bandlab-session.pcap --filter "websocket or host api.bandlab.com"
```

## Requirements

- OpenCode with REA MCP server configured
- Termux (for download_file tool)
- Analysis providers (optional but recommended):
  - Ghidra (for decompilation)
  - JEB (for Android/Java)
  - Hopper (for Mach-O/iOS)
  - Rizin (for general binary analysis)
  - JADX (for APK decompilation)
  - tshark/Wireshark (for PCAP)

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `REA_OUTPUT_DIR` | `~/rea-output` | Output directory for downloads/extractions |
| `REA_DEFAULT_PROVIDER` | auto | Preferred provider (ghidra, hopper, jeb, rizin) |
| `REA_TIMEOUT_MS` | 300000 | Analysis timeout in milliseconds |

## Output

All analyses produce structured evidence with:
- **Confidence**: observed/derived/inferred
- **Authority**: shipped-artifact/controlled-replay/analyst-inference
- **Limitations**: Known gaps in analysis
- **Evidence links**: Cross-references to related findings

## License

MIT - Part of antigravity agent toolkit.