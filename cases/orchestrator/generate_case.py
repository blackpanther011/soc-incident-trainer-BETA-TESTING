#!/usr/bin/env python3
"""
SOC Incident Trainer - Case Generator Orchestrator (Improved)
Supports multiple scenarios with controlled log generation.
"""

import argparse
import json
import random
import subprocess
from datetime import datetime
from pathlib import Path

# ===================== CONFIG =====================
CASES_DIR = Path("cases")
ARTIFACTS_BASE = Path("artifacts")

SCENARIOS = {
    "brute-force": {
        "logsim": "logsim-windows",
        "scenario": "brute-force",
        "description": "Password spray attack against domain controller",
        "root_cause": "weak_password",
        "containment": ["block_ip", "disable_account", "force_password_reset"],
        "evidence": ["windows_events", "memory_dump"],
        "threat_ip_placeholder": "ATTACKER_IP",
        "mitre": ["T1110.003"]
    },
    "port-scan": {
        "logsim": "logsim-asa",
        "scenario": "port-scan",
        "description": "External reconnaissance port scan",
        "root_cause": "exposed_service",
        "containment": ["block_ip", "isolate_host"],
        "evidence": ["firewall_logs", "pcap"],
        "threat_ip_placeholder": "SCANNER_IP",
        "mitre": ["T1595"]
    },
    "malware-burst": {
        "logsim": "logsim-cef",
        "scenario": "malware-burst",
        "description": "Ransomware or trojan infection wave",
        "root_cause": "phishing_email",
        "containment": ["isolate_host", "block_ip", "kill_process"],
        "evidence": ["windows_events", "memory_dump", "pcap"],
        "threat_ip_placeholder": "C2_IP",
        "mitre": ["T1486", "T1027"]
    },
    "auth-burst": {
        "logsim": "logsim-syslog",
        "scenario": "auth-burst",
        "description": "Failed login storm (credential stuffing)",
        "root_cause": "compromised_credentials",
        "containment": ["disable_account", "block_ip"],
        "evidence": ["auth_logs", "windows_events"],
        "threat_ip_placeholder": "ATTACKER_IP",
        "mitre": ["T1110"]
    }
}

# =================================================

def run_log_simulator(tool: str, scenario: str, duration: str = "3m", count: int = None, 
                     output_file: Path = None, seed: int = None):
    """Run log simulator with better control"""
    if output_file is None:
        output_file = Path("temp.log")
    
    cmd = [
        "uvx", "--from", "git+https://github.com/expanso-io/log-simulators",
        tool,
        "--duration", duration,
        "--output", str(output_file),
        "--scenario", scenario
    ]
    
    if count:
        cmd.extend(["--count", str(count)])
        print(f"🚀 Generating exactly {count} events...")
    else:
        print(f"🚀 Running for duration: {duration}...")
    
    if seed:
        cmd.extend(["--seed", str(seed)])
    
    print(f"Command: {' '.join(cmd)}")
    print("⏳ First run may take 30-90 seconds (downloading tools)...")
    
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=240)
        if result.returncode == 0:
            size_kb = output_file.stat().st_size / 1024
            print(f"✅ Log generation completed → {output_file} ({size_kb:.1f} KB)")
        else:
            print("❌ Simulator failed:")
            print(result.stderr)
    except subprocess.TimeoutExpired:
        print("⏰ Timeout reached — file may still contain useful logs.")
    except Exception as e:
        print(f"❌ Error running simulator: {e}")
    
    return output_file

def create_case(scenario_name: str, case_id: str = None):
    if case_id is None:
        case_id = f"case_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    
    case_dir = CASES_DIR / case_id
    case_dir.mkdir(parents=True, exist_ok=True)
    
    scenario = SCENARIOS[scenario_name]
    
    # Generate logs
    log_file = case_dir / f"{scenario_name}_events.log"
    run_log_simulator(
        tool=scenario["logsim"],
        scenario=scenario["scenario"],
        duration="3m",
        count=800,                    # Good balance for testing
        output_file=log_file,
        seed=random.randint(10000, 999999)
    )
    
    # Simple threat IP injection
    threat_ip = "203.0.113.45"   # TODO: Make dynamic later
    try:
        content = log_file.read_text(encoding="utf-8", errors="ignore")
        content = content.replace(scenario.get("threat_ip_placeholder", "ATTACKER_IP"), threat_ip)
        log_file.write_text(content, encoding="utf-8")
        print(f"✅ Injected threat IP: {threat_ip}")
    except Exception as e:
        print(f"Warning: Could not inject IP: {e}")
    
    # Create manifest
    manifest = {
        "case_id": case_id,
        "title": f"SOC Incident: {scenario['description']}",
        "description": scenario["description"],
        "timestamp": datetime.now().isoformat(),
        "difficulty": "medium",
        "ground_truth": {
            "root_cause": scenario["root_cause"],
            "containment_priority": scenario["containment"],
            "evidence_checklist": scenario["evidence"],
            "key_iocs": [threat_ip],
            "mitre_techniques": scenario["mitre"]
        },
        "logs": [log_file.name],
        "artifacts": []
    }
    
    manifest_path = case_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2))
    print(f"\n🎉 Case generated successfully: {case_dir}")
    print(f"   Scenario: {scenario_name}")
    return case_dir

def main():
    parser = argparse.ArgumentParser(description="Generate SOC training cases")
    parser.add_argument("--scenario", choices=SCENARIOS.keys(), required=True,
                        help="Choose incident type")
    parser.add_argument("--case-id", default=None, help="Custom case folder name")
    args = parser.parse_args()
    
    create_case(args.scenario, args.case_id)

if __name__ == "__main__":
    main() 