#!/usr/bin/env python3
"""
REA Analyzer MCP Tool - Programmatic interface for REA workflows.
Can be used as an MCP tool in OpenCode or called directly.
"""

import json
import asyncio
import subprocess
import os
from pathlib import Path
from typing import Dict, Any, Optional, List

class REAAnalyzer:
    def __init__(self, output_dir: Optional[str] = None):
        self.output_dir = Path(output_dir or os.environ.get("REA_OUTPUT_DIR", Path.home() / "rea-output"))
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.rea_script = Path(__file__).parent / "rea.sh"
    
    async def _run_rea(self, args: List[str]) -> Dict[str, Any]:
        """Run rea.sh script and return parsed output."""
        cmd = [str(self.rea_script)] + args
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await proc.communicate()
        
        return {
            "success": proc.returncode == 0,
            "stdout": stdout.decode() if stdout else "",
            "stderr": stderr.decode() if stderr else "",
            "returncode": proc.returncode
        }
    
    async def analyze_apk(self, path: str, options: Optional[Dict] = None) -> Dict[str, Any]:
        """Analyze Android APK."""
        opts = options or {}
        args = ["analyze", "apk", path]
        if opts.get("manifest"): args.append("--manifest")
        if opts.get("strings"): args.append("--strings")
        if opts.get("libs"): args.append("--libs")
        if opts.get("decompile"): args.append("--decompile")
        if opts.get("deep"): args.append("--deep")
        if opts.get("filter"): args.extend(["--filter", opts["filter"]])
        return await self._run_rea(args)
    
    async def analyze_ipa(self, path: str, options: Optional[Dict] = None) -> Dict[str, Any]:
        """Analyze iOS IPA."""
        opts = options or {}
        args = ["analyze", "ipa", path]
        if opts.get("plist"): args.append("--plist")
        if opts.get("strings"): args.append("--strings")
        if opts.get("binaries"): args.append("--binaries")
        if opts.get("entitlements"): args.append("--entitlements")
        if opts.get("deep"): args.append("--deep")
        return await self._run_rea(args)
    
    async def analyze_binary(self, path: str, options: Optional[Dict] = None) -> Dict[str, Any]:
        """Analyze generic binary (ELF, PE, Mach-O, raw)."""
        opts = options or {}
        args = ["analyze", "binary", path]
        if opts.get("arch"): args.extend(["--arch", opts["arch"]])
        if opts.get("functions"): args.append("--functions")
        if opts.get("strings"): args.append("--strings")
        if opts.get("xrefs"): args.extend(["--xrefs", opts["xrefs"]])
        if opts.get("decompile"): args.extend(["--decompile", opts["decompile"]])
        return await self._run_rea(args)
    
    async def analyze_pcap(self, path: str, options: Optional[Dict] = None) -> Dict[str, Any]:
        """Analyze PCAP network capture."""
        opts = options or {}
        args = ["analyze", "pcap", path]
        if opts.get("filter"): args.extend(["--filter", opts["filter"]])
        if opts.get("endpoints"): args.append("--endpoints")
        if opts.get("protocols"): args.append("--protocols")
        if opts.get("follow"): args.extend(["--follow", opts["follow"]])
        return await self._run_rea(args)
    
    async def analyze_asar(self, path: str, options: Optional[Dict] = None) -> Dict[str, Any]:
        """Analyze Electron/ASAR archive."""
        opts = options or {}
        args = ["analyze", "asar", path]
        if opts.get("extract"): args.append("--extract")
        if opts.get("list"): args.append("--list")
        if opts.get("main"): args.append("--main")
        if opts.get("preload"): args.append("--preload")
        return await self._run_rea(args)
    
    async def analyze_wasm(self, path: str, options: Optional[Dict] = None) -> Dict[str, Any]:
        """Analyze WebAssembly module."""
        opts = options or {}
        args = ["analyze", "wasm", path]
        if opts.get("functions"): args.append("--functions")
        if opts.get("imports"): args.append("--imports")
        if opts.get("exports"): args.append("--exports")
        if opts.get("decompile"): args.extend(["--decompile", opts["decompile"]])
        return await self._run_rea(args)
    
    async def download_bandlab(self, version: str = "latest", arch: str = "arm64-v8a") -> Dict[str, Any]:
        """Download BandLab APK."""
        return await self._run_rea(["download-bandlab", "--version", version, "--arch", arch])
    
    async def session_status(self) -> Dict[str, Any]:
        """Get REA session status."""
        return await self._run_rea(["session-status"])
    
    async def list_providers(self) -> Dict[str, Any]:
        """List available REA providers."""
        return await self._run_rea(["providers"])
    
    async def close_session(self, snapshot_path: Optional[str] = None) -> Dict[str, Any]:
        """Close REA session."""
        args = ["close"]
        if snapshot_path: args.extend(["--snapshot", snapshot_path])
        return await self._run_rea(args)


# MCP Tool Interface
async def rea_analyze(params: Dict[str, Any]) -> Dict[str, Any]:
    """
    MCP tool entry point.
    
    Parameters:
    - target: "apk" | "ipa" | "binary" | "pcap" | "asar" | "wasm" | "bandlab" | "status" | "providers" | "close"
    - path: File path (for analyze targets)
    - options: Analysis options (dict)
    - version: BandLab version (for bandlab target)
    - arch: Architecture (for bandlab/binary targets)
    - snapshot_path: Snapshot path (for close target)
    """
    analyzer = REAAnalyzer()
    target = params.get("target", "")
    
    try:
        if target == "apk":
            return await analyzer.analyze_apk(params["path"], params.get("options"))
        elif target == "ipa":
            return await analyzer.analyze_ipa(params["path"], params.get("options"))
        elif target == "binary":
            return await analyzer.analyze_binary(params["path"], params.get("options"))
        elif target == "pcap":
            return await analyzer.analyze_pcap(params["path"], params.get("options"))
        elif target == "asar":
            return await analyzer.analyze_asar(params["path"], params.get("options"))
        elif target == "wasm":
            return await analyzer.analyze_wasm(params["path"], params.get("options"))
        elif target == "bandlab":
            return await analyzer.download_bandlab(
                params.get("version", "latest"),
                params.get("arch", "arm64-v8a")
            )
        elif target == "status":
            return await analyzer.session_status()
        elif target == "providers":
            return await analyzer.list_providers()
        elif target == "close":
            return await analyzer.close_session(params.get("snapshot_path"))
        else:
            return {"success": False, "error": f"Unknown target: {target}"}
    except Exception as e:
        return {"success": False, "error": str(e)}


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1:
        # CLI usage: python rea_mcp.py <target> [json_params]
        target = sys.argv[1]
        params = {"target": target}
        if len(sys.argv) > 2:
            params.update(json.loads(sys.argv[2]))
        result = asyncio.run(rea_analyze(params))
        print(json.dumps(result, indent=2))
    else:
        print("Usage: python rea_mcp.py <target> [json_params]")
        print("Targets: apk, ipa, binary, pcap, asar, wasm, bandlab, status, providers, close")