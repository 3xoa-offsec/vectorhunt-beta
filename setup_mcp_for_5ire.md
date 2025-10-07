# VectorHunt AI MCP Setup for 5ire AI Assistant

## Quick Setup Instructions

### 1. Start VectorHunt AI Server
```bash
# In terminal 1 - Start the main server
cd "/home/kali/Desktop/project (2)"
python vectorhunt_ai/server.py
```

### 2. Start MCP Server
```bash
# In terminal 2 - Start the MCP server
cd "/home/kali/Desktop/project (2)"
python start_mcp.py
```

### 3. Configure 5ire AI Assistant

#### Option A: If 5ire AI supports MCP configuration files
Copy the `mcp_config.json` file to your 5ire AI configuration directory.

#### Option B: Manual Configuration
Add this configuration to your 5ire AI assistant settings:

```json
{
  "mcpServers": {
    "vectorhunt-ai": {
      "command": "python",
      "args": ["/home/kali/Desktop/project (2)/start_mcp.py"],
      "env": {
        "VECTORHUNT_SERVER_URL": "http://localhost:8080",
        "VECTORHUNT_WEBSOCKET_URL": "ws://localhost:8081",
        "LOCAL_LLAMA_URL": "http://10.71.61.180:11434",
        "LOCAL_LLAMA_MODEL": "mistral:latest"
      }
    }
  }
}
```

#### Option C: Direct Connection
If 5ire AI supports direct MCP connections, use:
- **MCP Server URL**: `http://localhost:8080/mcp`
- **WebSocket URL**: `ws://localhost:8081`

### 4. Available MCP Tools

Once connected, 5ire AI will have access to these VectorHunt AI tools:

#### Security Scanning Tools
- `analyze_target(target)` - Intelligent target analysis
- `nmap_scan(target, scan_type, ports)` - Network scanning
- `nuclei_scan(target, severity, tags)` - Vulnerability scanning
- `gobuster_scan(url, mode, wordlist)` - Directory discovery
- `prowler_scan(provider, profile, region)` - Cloud security
- `trivy_scan(target, scan_type, severity)` - Container scanning

#### AI-Powered Analysis
- `create_attack_chain(target, objective)` - Generate attack sequences
- `search_vulnerabilities(query, limit)` - Knowledge base search
- `http_security_analysis(url, comprehensive)` - Web security analysis
- `browser_security_analysis(url, headless)` - Dynamic testing

#### Reporting & Intelligence
- `generate_report(target, report_type, format)` - Generate reports
- `run_portswigger_lab(lab_id, automated)` - Practice labs
- `get_system_status()` - Platform health check

### 5. Example Usage in 5ire AI

Once configured, you can ask 5ire AI:

```
"Scan example.com for vulnerabilities using VectorHunt AI"
"Analyze the security of https://testsite.com"
"Create an attack chain for penetration testing target.com"
"Generate a security report for my recent scans"
```

### 6. Troubleshooting

#### Check MCP Connection
```bash
# Test MCP server directly
curl http://localhost:8080/api/health
```

#### Check Ollama Connection
```bash
# Test local Ollama
curl http://10.71.61.180:11434/api/tags
```

#### View Logs
```bash
# VectorHunt AI logs
tail -f logs/vectorhunt.log

# MCP server logs
python start_mcp.py --debug
```

### 7. Security Notes

- VectorHunt AI runs in **safe mode** by default
- All scans are logged and auditable
- Default admin credentials: `admin` / `VectorHunt2024!`
- Change default passwords in production
- Only scan authorized targets

### 8. Advanced Configuration

#### Custom AI Models
Edit `.env` file to use different models:
```bash
LOCAL_LLAMA_MODEL=llama3:8b
# or
LOCAL_LLAMA_MODEL=codellama:13b
```

#### Enterprise Features
- RBAC and user management
- Compliance reporting (PCI DSS, OWASP, ISO 27001)
- Audit logging and monitoring
- Distributed scanning capabilities

## Support

- **Documentation**: Check README.md
- **API Docs**: http://localhost:8080/api/docs
- **Health Check**: http://localhost:8080/api/health
- **WebSocket**: ws://localhost:8081

Your VectorHunt AI platform is now ready for integration with 5ire AI assistant!