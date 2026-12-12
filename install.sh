#!/usr/bin/env bash
# REA Analyzer Skill - Quick Installer
# Usage: curl -fsSL https://raw.githubusercontent.com/antigravity/rea-analyzer-skill/main/install.sh | bash

set -euo pipefail

REPO="antigravity/rea-analyzer-skill"
BRANCH="main"
INSTALL_DIR="${HOME}/.opencode/skill/rea-analyzer"
REPO_URL="https://github.com/${REPO}.git"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

log() { echo -e "${BLUE}[REA]${NC} $*"; }
ok() { echo -e "${GREEN}[OK]${NC} $*"; }
warn() { echo -e "${YELLOW}[WARN]${NC} $*"; }
err() { echo -e "${RED}[ERR]${NC} $*"; }

# Check dependencies
check_deps() {
    local missing=()
    for cmd in git curl; do
        command -v "$cmd" &>/dev/null || missing+=("$cmd")
    done
    if [[ ${#missing[@]} -gt 0 ]]; then
        err "Missing dependencies: ${missing[*]}"
        exit 1
    fi
}

# Install skill
install_skill() {
    log "Installing REA Analyzer skill to $INSTALL_DIR"
    mkdir -p "$INSTALL_DIR"
    
    if [[ -d "$INSTALL_DIR/.git" ]]; then
        log "Updating existing installation..."
        cd "$INSTALL_DIR"
        git fetch origin
        git reset --hard "origin/$BRANCH"
    else
        log "Cloning repository..."
        git clone --branch "$BRANCH" --depth 1 "$REPO_URL" "$INSTALL_DIR"
    fi
    
    # Make scripts executable
    chmod +x "$INSTALL_DIR/rea.sh"
    
    ok "Skill installed to $INSTALL_DIR"
}

# Add to PATH
setup_path() {
    local shell_rc=""
    case "${SHELL##*/}" in
        bash) shell_rc="$HOME/.bashrc" ;;
        zsh) shell_rc="$HOME/.zshrc" ;;
        fish) shell_rc="$HOME/.config/fish/config.fish" ;;
        *) shell_rc="$HOME/.profile" ;;
    esac
    
    local path_line="export PATH=\"\$HOME/.opencode/skill/rea-analyzer:\$PATH\""
    
    if [[ -f "$shell_rc" ]] && grep -q "rea-analyzer" "$shell_rc"; then
        log "PATH already configured in $shell_rc"
    else
        echo "" >> "$shell_rc"
        echo "# REA Analyzer Skill" >> "$shell_rc"
        echo "$path_line" >> "$shell_rc"
        ok "Added to PATH in $shell_rc"
        warn "Run 'source $shell_rc' or restart shell to use 'rea.sh' directly"
    fi
}

# Verify installation
verify() {
    if [[ -x "$INSTALL_DIR/rea.sh" ]]; then
        log "Verification:"
        "$INSTALL_DIR/rea.sh" session-status 2>&1 | head -5
        ok "Installation successful!"
        echo ""
        echo "Usage examples:"
        echo "  rea.sh download-bandlab"
        echo "  rea.sh analyze apk ~/rea-output/bandlab-latest-arm64-v8a.apk --manifest --libs"
        echo "  rea.sh analyze binary /bin/ls --functions"
        echo "  rea.sh session-status"
    else
        err "Installation failed"
        exit 1
    fi
}

main() {
    echo "╔════════════════════════════════════════╗"
    echo "║   REA Analyzer Skill Installer        ║"
    echo "║   Reverse Engineering Analysis        ║"
    echo "╚════════════════════════════════════════╝"
    echo ""
    
    check_deps
    install_skill
    setup_path
    verify
}

main "$@"