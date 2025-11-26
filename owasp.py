import subprocess
import re
import datetime
import os
import time # Added for potential delays between scans

# --- Configuration ---
TARGET = input("Enter a single IP or IP range (e.g., 192.168.1.1 or 192.168.1.0/24): ").strip()
# Determine if target is a range (CIDR) or a single IP for Nikto/hping3
IS_RANGE = '/' in TARGET
OUTPUT_FILE = f"security_report_{TARGET.replace('/', '_').replace('.', '-')}_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"

# This list is used to order the severity of found vulnerabilities against the OWASP Top 10
OWASP_TOP_10_PRIORITY = {
    "Injection": 10,
    "Broken Access Control": 9,
    "Cryptographic Failures": 8,
    "Insecure Design": 7,
    "Security Misconfiguration": 6,
    "Vulnerable and Outdated Components": 5,
    "Identification and Authentication Failures": 4,
    "Software and Data Integrity Failures": 3,
    "Security Logging and Monitoring Failures": 2,
    "Server-Side Request Forgery (SSRF)": 1
}

# --- Tool Commands ---
# 1. Nmap Aggressive Scan (Service discovery, OS, ports)
NMAP_AGGRESSIVE_CMD = [
    "sudo", "nmap", "-p-", "-sC", "-sV", "-O", "-A", "-T4", TARGET, "-oN", f"{TARGET.replace('/', '_')}_aggressive_scan.nmap"
]

# 2. Nmap Stealthy Scans (SYN, FIN, NULL, XMAS) - Focus on port 1-1000 for faster output
NMAP_STEALTHY_CMD = [
    "sudo", "nmap", "-sS", "-sF", "-sN", "-sX", "-p1-1000", "-T4", TARGET
]

# 3. Nikto Web Server Scanner (Only runs on a single IP)
# If a range is provided, this command must be run iteratively after identifying live hosts with open web ports (Port 80/443).
# We assume the user enters a single target if they intend to run Nikto directly.
NIKTO_CMD = [
    "nikto", "-h", TARGET, "-Tuning", "123", "-Display", "1234", "-Cgidirs", "all"
]

# 4. hping3 Firewall Test (Only runs on a single IP)
HPING3_CMD = [
    "sudo", "hping3", "-S", "-p", "80", "-c", "3", TARGET
]

def run_command(command, section_title, target_for_tool=None):
    """Executes a command and writes the output to the report file."""
    # Use the specific target if provided (for iterative scanning)
    target = target_for_tool if target_for_tool else TARGET
    
    # Check if a multi-target scan tool is being run on a range and warn/skip if necessary
    if IS_RANGE and (command[0] in ["nikto", "hping3"] or "-h" in command):
        return f"\n[!] SKIPPED {section_title}: Cannot run this single-target tool on an IP range ({TARGET}).\n"
        
    print(f"\n[+] Running {section_title} on {target}...")
    output = ""
    full_command = command
    
    # Adjust command for iterative runs if target_for_tool is set
    if target_for_tool and target_for_tool != TARGET:
        full_command = [target_for_tool if item == TARGET else item for item in command]

    try:
        # Check=True will raise an exception for non-zero exit codes
        result = subprocess.run(full_command, capture_output=True, text=True, check=True, timeout=300) # Added timeout
        output = result.stdout + result.stderr
        print(f"    ...Finished. Writing results for {section_title}.")
    except subprocess.CalledProcessError as e:
        output = f"ERROR executing {full_command[0]}: {e.output + e.stderr}"
        print(f"    ...Error encountered: {output.splitlines()[0]}")
    except FileNotFoundError:
        output = f"ERROR: Command not found. Ensure {' '.join(full_command[:2])} is installed and in your PATH."
        print(f"    ...Error: Tool not found.")
    except subprocess.TimeoutExpired:
        output = f"ERROR: Command timed out after 5 minutes."
        print(f"    ...Error: Timed out.")
        
    with open(OUTPUT_FILE, 'a') as f:
        f.write(f"\n{'='*60}\n## {section_title} Results on {target}\n{'='*60}\n")
        f.write(output)
    
    return output

def extract_and_rank_vulnerabilities(nmap_output, nikto_output):
    """Parses tool outputs and attempts to identify and rank vulnerabilities against OWASP."""
    
    vulnerabilities = {}
    
    # --- 1. Process Nmap Output (Focus on Injection, Auth, Components) ---
    # Simple regex to find common vulnerability indicators in Nmap's script output
    nmap_vuln_pattern = re.compile(r'(\d+)/tcp\s+open\s+.*?\n(.*?)(?:_VULN_|\svuln\s|\serror|\sweak|\sunsafe|\sversion)', re.DOTALL)
    
    for match in nmap_vuln_pattern.finditer(nmap_output):
        port = match.group(1)
        details = match.group(2).strip().split('\n')[0] 
        
        # Rough classification
        if "sql" in details.lower() or "command" in details.lower():
            vuln_name = "Injection (A03)"
        elif "login" in details.lower() or "password" in details.lower() or "anonymous" in details.lower():
            vuln_name = "Identification and Authentication Failures (A07)"
        elif "version" in details.lower() or "outdated" in details.lower():
            vuln_name = "Vulnerable and Outdated Components (A06)"
        else:
            vuln_name = "Unclassified Nmap Vuln"
            
        key = f"{vuln_name} on Port {port}"
        vulnerabilities[key] = vulnerabilities.get(key, 0) + 1

    # --- 2. Process Nikto Output (Focus on Misconfig, Components) ---
    # Nikto's output is usually clearer. Look for the "+ [number]" format
    nikto_vuln_pattern = re.compile(r'(\+\s\d+)\s(.*?)(\s+HTTP\/\d.\d)', re.DOTALL)
    
    for match in nikto_vuln_pattern.finditer(nikto_output):
        details = match.group(2).strip()
        
        # Rough classification
        if "misconfig" in details.lower() or "default" in details.lower() or "options" in details.lower():
            vuln_name = "Security Misconfiguration (A05)"
        elif "outdated" in details.lower() or "version" in details.lower() or "EOL" in details.lower():
            vuln_name = "Vulnerable and Outdated Components (A06)"
        else:
            vuln_name = "Unclassified Nikto Finding"
            
        key = f"{vuln_name} (Nikto)"
        vulnerabilities[key] = vulnerabilities.get(key, 0) + 1


    # Rank the vulnerabilities by the OWASP Top 10 priority score
    ranked_vulnerabilities = sorted(
        vulnerabilities.items(),
        # Get the OWASP category name without the (AXX) part for priority lookup
        key=lambda item: OWASP_TOP_10_PRIORITY.get(item[0].split('(')[0].strip(), 0),
        reverse=True
    )
    
    return ranked_vulnerabilities


def main():
    """Main function to run the full security analysis."""
    print("--- Starting Advanced Security Scan Orchestration ---")
    print(f"Target: {TARGET}")
    print(f"Results will be saved to: {OUTPUT_FILE}")
    
    # 1. Run Aggressive Nmap Scan
    aggressive_output = run_command(NMAP_AGGRESSIVE_CMD, "NMAP AGGRESSIVE SCAN (OS/Service/Vulnerability)")
    
    # 2. Run Stealthy Nmap Scans
    # This is mainly for firewall testing and is less crucial for vulns.
    run_command(NMAP_STEALTHY_CMD, "NMAP STEALTHY SCAN (SYN/FIN/NULL/XMAS)")
    
    # 3. Run hping3 Command (Only if not a range)
    hping_output = run_command(HPING3_CMD, "HPING3 FIREWALL TEST (TCP SYN on Port 80)")
    
    # 4. Run Nikto Web Scanner (Only if not a range)
    nikto_output = run_command(NIKTO_CMD, "NIKTO WEB SERVER SCANNER (Checks Misconfigurations)")
    
    # 5. Process and Rank Vulnerabilities
    ranked_vulns = extract_and_rank_vulnerabilities(aggressive_output, nikto_output)

    # 6. Write Final Vulnerability Report
    with open(OUTPUT_FILE, 'a') as f:
        f.write(f"\n\n{'#'*60}\n# FINAL VULNERABILITY & OWASP TOP 10 COMPARISON\n{'#'*60}\n")
        
        if not ranked_vulns:
            f.write("No specific vulnerabilities were clearly flagged by the automated tools.\n")
        else:
            f.write("The following potential vulnerabilities were identified and **ranked by OWASP Top 10 Priority**:\n\n")
            
            for rank, (vuln_name, count) in enumerate(ranked_vulns, 1):
                owasp_category = vuln_name.split('(')[0].strip()
                # Get the priority score, which determines the 'danger' order
                priority = OWASP_TOP_10_PRIORITY.get(owasp_category, 0)
                
                f.write(f"--- RANK {rank} (Priority Score: {priority}) ---\n")
                f.write(f"VULNERABILITY: **{vuln_name}**\n")
                f.write(f"SOURCE: Detected by { 'Nikto' if '(Nikto)' in vuln_name else 'Nmap'}.\n")
                f.write(f"ACTION: **HIGH DANGER.** Manually verify this risk.\n\n")
                
        f.write("\n\n---\n\n## OWASP TOP 10 (2021) Master Checklist for Manual Review\n")
        for name, priority in sorted(OWASP_TOP_10_PRIORITY.items(), key=lambda item: item[1], reverse=True):
            f.write(f"- [ ] A{11-priority}:2021 - **{name}** (Priority Rank: {priority})\n")

    print(f"\n[+] Scan completed. Full report saved to '{OUTPUT_FILE}'.")

if __name__ == "__main__":
    main()