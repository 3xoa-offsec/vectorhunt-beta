import subprocess
import shlex

def _run_tool(command):
    """
    A helper function to run a command and handle errors.
    """
    try:
        result = subprocess.run(command, capture_output=True, text=True, check=True)
        return result.stdout
    except FileNotFoundError:
        return f"Error: The command '{command[0]}' was not found."
    except subprocess.CalledProcessError as e:
        return f"Error executing '{' '.join(command)}':\n{e.stderr}"

# Nmap - Advanced port scanning with custom NSE scripts and service detection
def nmap_scan(target, options=""):
    """
    Performs an Nmap scan on the given target.
    """
    command = ["nmap"] + shlex.split(options) + [target]
    return _run_tool(command)

# Rustscan - Ultra-fast port scanner with intelligent rate limiting
def rustscan_scan(target, options=""):
    """
    Performs a Rustscan on the given target.
    """
    command = ["rustscan"] + shlex.split(options) + ["-a", target]
    return _run_tool(command)

# Masscan - High-speed Internet-scale port scanning with banner grabbing
def masscan_scan(target, options=""):
    """
    Performs a Masscan on the given target.
    """
    command = ["masscan"] + shlex.split(options) + [target]
    return _run_tool(command)

# AutoRecon - Comprehensive automated reconnaissance with 35+ parameters
def autorecon_scan(target, options=""):
    """
    Performs an AutoRecon scan on the given target.
    """
    command = ["autorecon"] + shlex.split(options) + [target]
    return _run_tool(command)

# Amass - Advanced subdomain enumeration and OSINT gathering
def amass_scan(target, options=""):
    """
    Performs an Amass scan on the given target.
    """
    command = ["amass", "enum"] + shlex.split(options) + ["-d", target]
    return _run_tool(command)

# Subfinder - Fast passive subdomain discovery with multiple sources
def subfinder_scan(target, options=""):
    """
    Performs a Subfinder scan on the given target.
    """
    command = ["subfinder"] + shlex.split(options) + ["-d", target]
    return _run_tool(command)

# Fierce - DNS reconnaissance and zone transfer testing
def fierce_scan(target, options=""):
    """
    Performs a Fierce scan on the given target.
    """
    command = ["fierce"] + shlex.split(options) + ["--domain", target]
    return _run_tool(command)

# DNSEnum - DNS information gathering and subdomain brute forcing
def dnsenum_scan(target, options=""):
    """
    Performs a DNSEnum scan on the given target.
    """
    command = ["dnsenum"] + shlex.split(options) + [target]
    return _run_tool(command)

# TheHarvester - Email and subdomain harvesting from multiple sources
def theharvester_scan(target, options=""):
    """
    Performs a TheHarvester scan on the given target.
    """
    command = ["theharvester"] + shlex.split(options) + ["-d", target]
    return _run_tool(command)

# ARP-Scan - Network discovery using ARP requests
def arpscan_scan(target, options=""):
    """
    Performs an ARP-Scan on the given target.
    """
    command = ["arp-scan"] + shlex.split(options) + [target]
    return _run_tool(command)

# NBTScan - NetBIOS name scanning and enumeration
def nbtscan_scan(target, options=""):
    """
    Performs an NBTScan on the given target.
    """
    command = ["nbtscan"] + shlex.split(options) + [target]
    return _run_tool(command)

# RPCClient - RPC enumeration and null session testing
def rpcclient_scan(target, options=""):
    """
    Performs an RPCClient scan on the given target.
    """
    command = ["rpcclient"] + shlex.split(options) + [target]
    return _run_tool(command)

# Enum4linux - SMB enumeration with user, group, and share discovery
def enum4linux_scan(target, options=""):
    """
    Performs an Enum4linux scan on the given target.
    """
    command = ["enum4linux"] + shlex.split(options) + [target]
    return _run_tool(command)

# Enum4linux-ng - Advanced SMB enumeration with enhanced logging
def enum4linux_ng_scan(target, options=""):
    """
    Performs an Enum4linux-ng scan on the given target.
    """
    command = ["enum4linux-ng"] + shlex.split(options) + [target]
    return _run_tool(command)

# SMBMap - SMB share enumeration and exploitation
def smbmap_scan(target, options=""):
    """
    Performs an SMBMap scan on the given target.
    """
    command = ["smbmap"] + shlex.split(options) + [target]
    return _run_tool(command)

# Responder - LLMNR, NBT-NS and MDNS poisoner for credential harvesting
def responder_scan(target, options=""):
    """
    Performs a Responder scan on the given target.
    """
    command = ["responder"] + shlex.split(options) + [target]
    return _run_tool(command)

# NetExec - Network service exploitation framework (formerly CrackMapExec)
def netexec_scan(target, options=""):
    """
    Performs a NetExec scan on the given target.
    """
    command = ["netexec"] + shlex.split(options) + [target]
    return _run_tool(command)

# Nuclei - Fast and customizable vulnerability scanner
def nuclei_scan(target, options=""):
    """
    Performs a Nuclei scan on the given target.
    """
    command = ["nuclei"] + shlex.split(options) + ["-u", target]
    return _run_tool(command)

# testssl.sh - A free command line tool which checks a server's service on any port for the support of TLS/SSL ciphers, protocols as well as recent cryptographic flaws and more.
def testssl_scan(target, options=""):
    """
    Performs a testssl.sh scan on the given target.
    """
    command = ["testssl.sh"] + shlex.split(options) + [target]
    return _run_tool(command)
