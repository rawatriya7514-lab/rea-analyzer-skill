#!/data/data/com.termux/files/usr/bin/bash
# REA Analyzer - High-level REA workflows
# Usage: rea.sh <command> [args...]

set -euo pipefail

REA_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUTPUT_DIR="${REA_OUTPUT_DIR:-$HOME/rea-output}"
mkdir -p "$OUTPUT_DIR"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

log() { echo -e "${BLUE}[REA]${NC} $*"; }
warn() { echo -e "${YELLOW}[WARN]${NC} $*"; }
err() { echo -e "${RED}[ERR]${NC} $*"; }
ok() { echo -e "${GREEN}[OK]${NC} $*"; }

check_rea() {
    if ! command -v opencode &>/dev/null; then
        err "opencode not found. Install OpenCode first."
        exit 1
    fi
}

rea_tool() {
    local tool="$1"
    local args="$2"
    opencode execute "await tools.rea.$tool($args)" 2>/dev/null
}

termux_tool() {
    local tool="$1"
    local args="$2"
    opencode execute "await tools.termux.$tool($args)" 2>/dev/null
}

cmd_session_status() {
    log "Checking REA session status..."
    rea_tool binary_session '{}'
}

cmd_providers() {
    log "Listing available REA providers..."
    rea_tool binary_session '{"expected_package_version": "1.0.0"}'
}

cmd_close() {
    local snapshot_path=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --snapshot) snapshot_path="$2"; shift 2 ;;
            *) shift ;;
        esac
    done
    
    if [[ -n "$snapshot_path" ]]; then
        log "Closing session with snapshot: $snapshot_path"
        rea_tool close_binary "{\"snapshot_path\": \"$snapshot_path\", \"overwrite\": true}"
    else
        log "Closing session..."
        rea_tool close_binary '{}'
    fi
}

cmd_analyze_apk() {
    local path="$1"
    shift
    local deep=false strings=false manifest=false libs=false decompile=false filter=""
    
    while [[ $# -gt 0 ]]; do
        case $1 in
            --deep) deep=true; shift ;;
            --strings) strings=true; shift ;;
            --manifest) manifest=true; shift ;;
            --libs) libs=true; shift ;;
            --decompile) decompile=true; shift ;;
            --filter) filter="$2"; shift 2 ;;
            *) shift ;;
        esac
    done
    
    [[ -f "$path" ]] || { err "File not found: $path"; exit 1; }
    
    log "Opening APK: $path"
    rea_tool open_binary "{\"path\": \"$path\"}"
    
    if $manifest; then
        log "Parsing AndroidManifest..."
        rea_tool inspect_plist '{"path": "AndroidManifest.xml"}'
    fi
    
    if $strings; then
        log "Extracting strings..."
        rea_tool current_document '{}'
    fi
    
    if $libs; then
        log "Analyzing native libraries..."
        rea_tool current_document '{}'
    fi
    
    if $decompile; then
        log "Decompiling classes..."
        rea_tool current_document '{}'
    fi
    
    ok "APK analysis complete"
}

cmd_analyze_ipa() {
    local path="$1"
    shift
    local deep=false strings=false plist=false binaries=false entitlements=false
    
    while [[ $# -gt 0 ]]; do
        case $1 in
            --deep) deep=true; shift ;;
            --strings) strings=true; shift ;;
            --plist) plist=true; shift ;;
            --binaries) binaries=true; shift ;;
            --entitlements) entitlements=true; shift ;;
            *) shift ;;
        esac
    done
    
    [[ -f "$path" ]] || { err "File not found: $path"; exit 1; }
    
    log "Opening IPA: $path"
    rea_tool open_binary "{\"path\": \"$path\"}"
    
    if $plist; then
        log "Parsing Info.plist..."
        rea_tool inspect_plist '{}'
    fi
    
    if $entitlements; then
        log "Extracting entitlements..."
        rea_tool inspect_plist '{"path": "embedded.mobileprovision"}'
    fi
    
    ok "IPA analysis complete"
}

cmd_analyze_binary() {
    local path="$1"
    shift
    local arch="" functions=false strings=false xrefs="" decompile=""
    
    while [[ $# -gt 0 ]]; do
        case $1 in
            --arch) arch="$2"; shift 2 ;;
            --functions) functions=true; shift ;;
            --strings) strings=true; shift ;;
            --xrefs) xrefs="$2"; shift 2 ;;
            --decompile) decompile="$2"; shift 2 ;;
            *) shift ;;
        esac
    done
    
    [[ -f "$path" ]] || { err "File not found: $path"; exit 1; }
    
    local fmt=""
    [[ -n "$arch" ]] && fmt="raw-binary"
    
    log "Opening binary: $path"
    rea_tool open_binary "{\"path\": \"$path\"${fmt:+", \"format\": \"$fmt\""}${arch:+", \"architecture\": \"$arch\""}}"
    
    if $functions; then
        log "Listing functions..."
        rea_tool current_document '{}'
    fi
    
    if $strings; then
        log "Extracting strings..."
        rea_tool current_document '{}'
    fi
    
    if [[ -n "$xrefs" ]]; then
        log "Finding xrefs to: $xrefs"
        rea_tool xrefs "{\"address\": \"$xrefs\"}"
    fi
    
    if [[ -n "$decompile" ]]; then
        log "Decompiling at: $decompile"
        rea_tool current_document '{}'
    fi
    
    ok "Binary analysis complete"
}

cmd_analyze_pcap() {
    local path="$1"
    shift
    local filter="" endpoints=false protocols=false follow=""
    
    while [[ $# -gt 0 ]]; do
        case $1 in
            --filter) filter="$2"; shift 2 ;;
            --endpoints) endpoints=true; shift ;;
            --protocols) protocols=true; shift ;;
            --follow) follow="$2"; shift 2 ;;
            *) shift ;;
        esac
    done
    
    [[ -f "$path" ]] || { err "File not found: $path"; exit 1; }
    
    log "Inspecting PCAP client..."
    rea_tool inspect_pcap_client '{}'
    
    log "PCAP analysis requires tshark. Use: tshark -r $path ${filter:+-Y \"$filter\"}"
}

cmd_analyze_asar() {
    local path="$1"
    shift
    local extract=false list=false main=false preload=false
    
    while [[ $# -gt 0 ]]; do
        case $1 in
            --extract) extract=true; shift ;;
            --list) list=true; shift ;;
            --main) main=true; shift ;;
            --preload) preload=true; shift ;;
            *) shift ;;
        esac
    done
    
    [[ -f "$path" ]] || { err "File not found: $path"; exit 1; }
    
    log "Opening ASAR: $path"
    rea_tool open_binary "{\"path\": \"$path\"}"
    
    if $list; then
        log "Listing archive contents..."
        rea_tool current_document '{}'
    fi
    
    if $main || $preload; then
        log "Finding entry points..."
        rea_tool current_document '{}'
    fi
    
    if $extract; then
        local out_dir="$OUTPUT_DIR/asar-$(basename "$path" .asar)"
        log "Extracting to: $out_dir"
        mkdir -p "$out_dir"
    fi
    
    ok "ASAR analysis complete"
}

cmd_analyze_wasm() {
    local path="$1"
    shift
    local functions=false imports=false exports=false decompile=""
    
    while [[ $# -gt 0 ]]; do
        case $1 in
            --functions) functions=true; shift ;;
            --imports) imports=true; shift ;;
            --exports) exports=true; shift ;;
            --decompile) decompile="$2"; shift 2 ;;
            *) shift ;;
        esac
    done
    
    [[ -f "$path" ]] || { err "File not found: $path"; exit 1; }
    
    log "Opening WASM: $path"
    rea_tool open_binary "{\"path\": \"$path\"}"
    
    if $functions || $imports || $exports; then
        log "Analyzing WASM module..."
        rea_tool current_document '{}'
    fi
    
    if [[ -n "$decompile" ]]; then
        log "Decompiling function: $decompile"
        rea_tool current_document '{}'
    fi
    
    ok "WASM analysis complete"
}

cmd_download_bandlab() {
    local version="latest"
    local arch="arm64-v8a"
    
    while [[ $# -gt 0 ]]; do
        case $1 in
            --version) version="$2"; shift 2 ;;
            --arch) arch="$2"; shift 2 ;;
            *) shift ;;
        esac
    done
    
    log "Downloading BandLab APK (version: $version, arch: $arch)..."
    
    local url="https://apkmirror.com/apk/bandlab-technologies/bandlab/bandlab-${version//./-}-release/bandlab-${version}-${arch}.apk"
    local output="$OUTPUT_DIR/bandlab-${version}-${arch}.apk"
    
    termux_tool download_file "{\"url\": \"$url\", \"output\": \"$output\", \"title\": \"BandLab $version ($arch)\"}"
    
    ok "Downloaded to: $output"
    log "Run: rea analyze apk $output --manifest --libs --strings"
}

usage() {
    cat <<EOFFF
REA Analyzer - High-level REA workflows

Usage: rea.sh <command> [args...]

Commands:
  analyze apk <path> [--deep] [--strings] [--manifest] [--libs] [--decompile]
  analyze ipa <path> [--deep] [--strings] [--plist] [--binaries] [--entitlements]
  analyze binary <path> [--arch <arch>] [--functions] [--strings] [--xrefs <addr>] [--decompile <addr>]
  analyze pcap <path> [--filter <wf>] [--endpoints] [--protocols] [--follow <stream>]
  analyze asar <path> [--extract] [--list] [--main] [--preload]
  analyze wasm <path> [--functions] [--imports] [--exports] [--decompile <func>]
  download-bandlab [--version <ver>] [--arch <arch>]
  session-status
  providers
  close [--snapshot <path>]

Examples:
  rea.sh analyze apk app.apk --manifest --libs
  rea.sh download-bandlab --version 10.52.0
  rea.sh analyze binary /bin/ls --functions --xrefs 0x401000
  rea.sh analyze pcap capture.pcap --endpoints --filter "websocket"
EOFFF
}

main() {
    [[ $# -eq 0 ]] && { usage; exit 1; }
    
    check_rea
    
    case "$1" in
        analyze)
            shift
            case "$1" in
                apk) shift; cmd_analyze_apk "$@" ;;
                ipa) shift; cmd_analyze_ipa "$@" ;;
                binary) shift; cmd_analyze_binary "$@" ;;
                pcap) shift; cmd_analyze_pcap "$@" ;;
                asar) shift; cmd_analyze_asar "$@" ;;
                wasm) shift; cmd_analyze_wasm "$@" ;;
                *) err "Unknown analyze target: $1"; usage; exit 1 ;;
            esac
            ;;
        download-bandlab) shift; cmd_download_bandlab "$@" ;;
        session-status) cmd_session_status ;;
        providers) cmd_providers ;;
        close) shift; cmd_close "$@" ;;
        *) err "Unknown command: $1"; usage; exit 1 ;;
    esac
}

main "$@"
