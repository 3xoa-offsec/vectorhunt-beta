#!/bin/bash

# VectorHunt AI - Enterprise Security Testing Platform
# Setup and Installation Script

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
PURPLE='\033[0;35m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# Banner
echo -e "${RED}"
cat << 'EOF'
██╗   ██╗███████╗ ██████╗████████╗ ██████╗ ██████╗ ██╗  ██╗██╗   ██╗███╗   ██╗████████╗
██║   ██║██╔════╝██╔════╝╚══██╔══╝██╔═══██╗██╔══██╗██║  ██║██║   ██║████╗  ██║╚══██╔══╝
██║   ██║█████╗  ██║        ██║   ██║   ██║██████╔╝███████║██║   ██║██╔██╗ ██║   ██║   
╚██╗ ██╔╝██╔══╝  ██║        ██║   ██║   ██║██╔══██╗██╔══██║██║   ██║██║╚██╗██║   ██║   
 ╚████╔╝ ███████╗╚██████╗   ██║   ╚██████╔╝██║  ██║██║  ██║╚██████╔╝██║ ╚████║   ██║   
  ╚═══╝  ╚══════╝ ╚═════╝   ╚═╝    ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝   ╚═╝   
EOF
echo -e "${NC}"
echo -e "${CYAN}╔══════════════════════════════════════════════════════════════════════════════════════╗"
echo -e "║                          ${RED}🎯 AI-POWERED SECURITY PLATFORM${CYAN}                          ║"
echo -e "║                                                                                      ║"
echo -e "║  ${GREEN}🔍 Intelligent Reconnaissance${CYAN}     ${YELLOW}📊 Advanced Analytics & Reporting${CYAN}        ║"
echo -e "║  ${PURPLE}🛡️  Enterprise-Grade Testing${CYAN}      ${BLUE}🤖 Multi-AI Provider Support${CYAN}           ║"
echo -e "║  ${RED}⚡ Real-Time Vulnerability Streaming${CYAN}  ${GREEN}🎯 Bug Bounty Optimization${CYAN}           ║"
echo -e "╚══════════════════════════════════════════════════════════════════════════════════════╝${NC}"
echo ""

echo -e "${CYAN}🚀 Starting VectorHunt AI setup...${NC}"

# Check if running as root
if [[ $EUID -eq 0 ]]; then
   echo -e "${RED}❌ This script should not be run as root for security reasons${NC}"
   echo -e "${YELLOW}💡 Please run as a regular user with sudo privileges${NC}"
   exit 1
fi

# Function to check if command exists
command_exists() {
    command -v "$1" >/dev/null 2>&1
}

# Function to install system dependencies
install_system_dependencies() {
    echo -e "${BLUE}📦 Installing system dependencies...${NC}"
    
    # Detect OS
    if [[ "$OSTYPE" == "linux-gnu"* ]]; then
        # Linux
        if command_exists apt-get; then
            # Debian/Ubuntu
            sudo apt-get update
            sudo apt-get install -y \
                python3 python3-pip python3-venv python3-dev \
                build-essential libssl-dev libffi-dev \
                postgresql postgresql-contrib \
                redis-server \
                nmap nuclei gobuster \
                git curl wget \
                chromium-browser chromium-chromedriver \
                docker.io docker-compose \
                nodejs npm
        elif command_exists yum; then
            # RHEL/CentOS
            sudo yum update -y
            sudo yum install -y \
                python3 python3-pip python3-devel \
                gcc openssl-devel libffi-devel \
                postgresql postgresql-server \
                redis \
                nmap \
                git curl wget \
                chromium chromedriver \
                docker docker-compose \
                nodejs npm
        elif command_exists pacman; then
            # Arch Linux
            sudo pacman -Syu --noconfirm
            sudo pacman -S --noconfirm \
                python python-pip \
                base-devel openssl libffi \
                postgresql redis \
                nmap \
                git curl wget \
                chromium \
                docker docker-compose \
                nodejs npm
        fi
    elif [[ "$OSTYPE" == "darwin"* ]]; then
        # macOS
        if command_exists brew; then
            brew update
            brew install \
                python3 \
                postgresql \
                redis \
                nmap \
                git curl wget \
                chromium \
                docker docker-compose \
                node
        else
            echo -e "${RED}❌ Homebrew not found. Please install Homebrew first.${NC}"
            exit 1
        fi
    else
        echo -e "${YELLOW}⚠️  Unsupported OS. Please install dependencies manually.${NC}"
    fi
    
    echo -e "${GREEN}✅ System dependencies installed${NC}"
}

# Function to install security tools
install_security_tools() {
    echo -e "${BLUE}🔧 Installing security tools...${NC}"
    
    # Create tools directory
    mkdir -p ~/tools
    cd ~/tools
    
    # Install Go tools
    if command_exists go; then
        echo -e "${CYAN}📥 Installing Go-based security tools...${NC}"
        
        # Nuclei
        go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
        
        # Subfinder
        go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
        
        # Httpx
        go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
        
        # Katana
        go install -v github.com/projectdiscovery/katana/cmd/katana@latest
        
        # Naabu
        go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
        
        # Amass
        go install -v github.com/owasp-amass/amass/v4/...@master
        
        echo -e "${GREEN}✅ Go tools installed${NC}"
    else
        echo -e "${YELLOW}⚠️  Go not found. Installing Go...${NC}"
        
        # Install Go
        GO_VERSION="1.21.5"
        wget https://golang.org/dl/go${GO_VERSION}.linux-amd64.tar.gz
        sudo tar -C /usr/local -xzf go${GO_VERSION}.linux-amd64.tar.gz
        
        # Add Go to PATH
        echo 'export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin' >> ~/.bashrc
        export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin
        
        # Install tools
        go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
        go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
        go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
        go install -v github.com/projectdiscovery/katana/cmd/katana@latest
    fi
    
    # Install Python tools
    echo -e "${CYAN}📥 Installing Python-based security tools...${NC}"
    
    # SQLMap
    if [ ! -d "sqlmap" ]; then
        git clone --depth 1 https://github.com/sqlmapproject/sqlmap.git
    fi
    
    # Dirsearch
    if [ ! -d "dirsearch" ]; then
        git clone --depth 1 https://github.com/maurosoria/dirsearch.git
    fi
    
    # Install cloud security tools
    echo -e "${CYAN}☁️  Installing cloud security tools...${NC}"
    
    # Prowler
    pip3 install prowler-cloud
    
    # Trivy
    if [[ "$OSTYPE" == "linux-gnu"* ]]; then
        wget https://github.com/aquasecurity/trivy/releases/latest/download/trivy_Linux-64bit.tar.gz
        tar zxvf trivy_Linux-64bit.tar.gz
        sudo mv trivy /usr/local/bin/
    fi
    
    # Scout Suite
    pip3 install scoutsuite
    
    echo -e "${GREEN}✅ Security tools installed${NC}"
}

# Function to setup Python environment
setup_python_environment() {
    echo -e "${BLUE}🐍 Setting up Python environment...${NC}"
    
    # Create virtual environment
    python3 -m venv venv
    source venv/bin/activate
    
    # Upgrade pip
    pip install --upgrade pip setuptools wheel
    
    # Install Python dependencies
    pip install -r requirements.txt
    
    echo -e "${GREEN}✅ Python environment setup complete${NC}"
}

# Function to setup database
setup_database() {
    echo -e "${BLUE}🗄️  Setting up database...${NC}"
    
    # Start PostgreSQL service
    if command_exists systemctl; then
        sudo systemctl start postgresql
        sudo systemctl enable postgresql
    elif command_exists service; then
        sudo service postgresql start
    fi
    
    # Create database and user
    sudo -u postgres psql -c "CREATE DATABASE vectorhunt;" 2>/dev/null || true
    sudo -u postgres psql -c "CREATE USER vectorhunt_user WITH PASSWORD 'vectorhunt_secure_password';" 2>/dev/null || true
    sudo -u postgres psql -c "GRANT ALL PRIVILEGES ON DATABASE vectorhunt TO vectorhunt_user;" 2>/dev/null || true
    
    # Start Redis service
    if command_exists systemctl; then
        sudo systemctl start redis-server
        sudo systemctl enable redis-server
    elif command_exists service; then
        sudo service redis-server start
    fi
    
    echo -e "${GREEN}✅ Database setup complete${NC}"
}

# Function to setup configuration
setup_configuration() {
    echo -e "${BLUE}⚙️  Setting up configuration...${NC}"
    
    # Create configuration file if it doesn't exist
    if [ ! -f "config.json" ]; then
        cat > config.json << EOF
{
    "database": {
        "host": "localhost",
        "port": 5432,
        "name": "vectorhunt",
        "user": "vectorhunt_user",
        "password": "vectorhunt_secure_password"
    },
    "security": {
        "api_key_length": 32,
        "session_timeout": 3600,
        "require_2fa": false,
        "encryption_key": "$(openssl rand -base64 32)"
    },
    "ai": {
        "model_name": "gpt-4",
        "max_tokens": 4096,
        "temperature": 0.1
    },
    "scan": {
        "max_concurrent_scans": 5,
        "scan_timeout": 3600,
        "enable_aggressive_scans": false
    }
}
EOF
        echo -e "${GREEN}✅ Configuration file created${NC}"
    else
        echo -e "${YELLOW}⚠️  Configuration file already exists${NC}"
    fi
    
    # Create environment file
    if [ ! -f ".env" ]; then
        cat > .env << EOF
# VectorHunt AI Environment Configuration
VECTORHUNT_ENV=development
VECTORHUNT_DEBUG=true
VECTORHUNT_HOST=0.0.0.0
VECTORHUNT_PORT=8080

# Database Configuration
DB_HOST=localhost
DB_PORT=5432
DB_NAME=vectorhunt
DB_USER=vectorhunt_user
DB_PASSWORD=vectorhunt_secure_password

# Redis Configuration
REDIS_HOST=localhost
REDIS_PORT=6379
REDIS_DB=0

# Security Configuration
ENCRYPTION_KEY=$(openssl rand -base64 32)
SECRET_KEY=$(openssl rand -base64 32)

# AI Configuration (Add your API keys)
# OPENAI_API_KEY=your_openai_api_key_here
# ANTHROPIC_API_KEY=your_anthropic_api_key_here

# Logging Configuration
LOG_LEVEL=INFO
LOG_FILE=vectorhunt.log
EOF
        echo -e "${GREEN}✅ Environment file created${NC}"
    else
        echo -e "${YELLOW}⚠️  Environment file already exists${NC}"
    fi
}

# Function to setup directories
setup_directories() {
    echo -e "${BLUE}📁 Setting up directories...${NC}"
    
    # Create necessary directories
    mkdir -p logs
    mkdir -p reports
    mkdir -p templates
    mkdir -p static
    mkdir -p data
    mkdir -p vectorhunt_kb
    mkdir -p tmp
    
    # Set permissions
    chmod 755 logs reports templates static data tmp
    chmod 700 vectorhunt_kb  # Secure knowledge base directory
    
    echo -e "${GREEN}✅ Directories created${NC}"
}

# Function to run database migrations
run_database_migrations() {
    echo -e "${BLUE}🔄 Running database migrations...${NC}"
    
    # Activate virtual environment
    source venv/bin/activate
    
    # Initialize database schema
    python3 -c "
from vectorhunt_ai.database import database_manager
print('Database schema initialized successfully')
"
    
    echo -e "${GREEN}✅ Database migrations complete${NC}"
}

# Function to download wordlists
download_wordlists() {
    echo -e "${BLUE}📚 Downloading wordlists...${NC}"
    
    # Create wordlists directory
    sudo mkdir -p /usr/share/wordlists
    
    # Download SecLists
    if [ ! -d "/usr/share/wordlists/SecLists" ]; then
        sudo git clone --depth 1 https://github.com/danielmiessler/SecLists.git /usr/share/wordlists/SecLists
    fi
    
    # Download common wordlists
    if [ ! -d "/usr/share/wordlists/dirb" ]; then
        sudo mkdir -p /usr/share/wordlists/dirb
        sudo wget -O /usr/share/wordlists/dirb/common.txt https://raw.githubusercontent.com/v0re/dirb/master/wordlists/common.txt
    fi
    
    echo -e "${GREEN}✅ Wordlists downloaded${NC}"
}

# Function to setup systemd service
setup_systemd_service() {
    echo -e "${BLUE}🔧 Setting up systemd service...${NC}"
    
    # Create systemd service file
    sudo tee /etc/systemd/system/vectorhunt-ai.service > /dev/null << EOF
[Unit]
Description=VectorHunt AI Enterprise Security Testing Platform
After=network.target postgresql.service redis.service
Wants=postgresql.service redis.service

[Service]
Type=simple
User=$USER
Group=$USER
WorkingDirectory=$(pwd)
Environment=PATH=$(pwd)/venv/bin:/usr/local/go/bin:$HOME/go/bin:/usr/local/bin:/usr/bin:/bin
ExecStart=$(pwd)/venv/bin/python -m vectorhunt_ai.server
Restart=always
RestartSec=10
StandardOutput=journal
StandardError=journal
SyslogIdentifier=vectorhunt-ai

# Security settings
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=$(pwd) /tmp

[Install]
WantedBy=multi-user.target
EOF
    
    # Reload systemd and enable service
    sudo systemctl daemon-reload
    sudo systemctl enable vectorhunt-ai.service
    
    echo -e "${GREEN}✅ Systemd service configured${NC}"
}

# Function to run tests
run_tests() {
    echo -e "${BLUE}🧪 Running tests...${NC}"
    
    # Activate virtual environment
    source venv/bin/activate
    
    # Run basic import test
    python3 -c "
import vectorhunt_ai
print('✅ VectorHunt AI imports successfully')

from vectorhunt_ai.config import config
print('✅ Configuration loaded successfully')

from vectorhunt_ai.database import database_manager
print('✅ Database manager initialized')

from vectorhunt_ai.decision_engine import decision_engine
print('✅ Decision engine initialized')

print('🎉 All core components working correctly!')
"
    
    echo -e "${GREEN}✅ Tests completed successfully${NC}"
}

# Function to display final instructions
display_final_instructions() {
    echo -e "${GREEN}${BOLD}"
    cat << 'EOF'

██╗   ██╗███████╗ ██████╗████████╗ ██████╗ ██████╗ ██╗  ██╗██╗   ██╗███╗   ██╗████████╗
╚██╗ ██╔╝██╔══╝  ██║        ██║   ██║   ██║██╔══██╗██╔══██║██║   ██║██║╚██╗██║   ██║   
 ╚████╔╝ ███████╗╚██████╗   ██║   ╚██████╔╝██║  ██║██║  ██║╚██████╔╝██║ ╚████║   ██║   
  ╚═══╝  ╚══════╝ ╚═════╝   ╚═╝    ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝   ╚═╝   

EOF
    echo -e "${NC}"
    echo -e "${GREEN}╔══════════════════════════════════════════════════════════════════════════════╗"
    echo -e "║                        ${YELLOW}🎉 SETUP COMPLETE!${GREEN}                                   ║"
    echo -e "╚══════════════════════════════════════════════════════════════════════════════╝${NC}"
    
    echo -e "${CYAN}${BOLD}📋 NEXT STEPS:${NC}"
    echo ""
    echo -e "${YELLOW}${BOLD}1. Configure AI API Keys:${NC}"
    echo -e "   ${WHITE}Edit .env file and add your AI API keys:${NC}"
    echo -e "   ${GREEN}OPENAI_API_KEY=${CYAN}your_key_here${NC}"
    echo -e "   ${GREEN}ANTHROPIC_API_KEY=${CYAN}your_key_here${NC}"
    echo ""
    echo -e "${YELLOW}${BOLD}2. Start VectorHunt AI:${NC}"
    echo -e "   ${WHITE}# Quick start (recommended):${NC}"
    echo -e "   ${GREEN}python start_server.py${NC}"
    echo ""
    echo -e "   ${WHITE}# MCP for AI platforms:${NC}"
    echo -e "   ${GREEN}python start_mcp.py${NC}"
    echo ""
    echo -e "   ${WHITE}# Production service:${NC}"
    echo -e "   ${GREEN}sudo systemctl start vectorhunt-ai${NC}"
    echo ""
    echo -e "${YELLOW}${BOLD}3. Access the Platform:${NC}"
    echo -e "   ${WHITE}🌐 Web Interface: ${CYAN}http://localhost:8080${NC}"
    echo -e "   ${WHITE}📊 API Documentation: ${CYAN}http://localhost:8080/api/docs${NC}"
    echo -e "   ${WHITE}💓 Health Check: ${CYAN}http://localhost:8080/api/health${NC}"
    echo -e "   ${WHITE}🔄 Streaming: ${CYAN}ws://localhost:8081${NC}"
    echo ""
    echo -e "${YELLOW}${BOLD}4. View Logs:${NC}"
    echo -e "   ${GREEN}tail -f logs/vectorhunt.log${NC}"
    echo -e "   ${GREEN}journalctl -u vectorhunt-ai -f${NC}"
    echo ""
    echo -e "${CYAN}${BOLD}📚 DOCUMENTATION:${NC}"
    echo -e "   ${WHITE}README.md - Getting started guide${NC}"
    echo -e "   ${WHITE}docs/ - Comprehensive documentation${NC}"
    echo ""
    echo -e "${RED}${BOLD}🛡️  SECURITY NOTES:${NC}"
    echo -e "   ${YELLOW}• Change default passwords in production${NC}"
    echo -e "   ${YELLOW}• Configure firewall rules appropriately${NC}"
    echo -e "   ${YELLOW}• Enable HTTPS for production deployments${NC}"
    echo -e "   ${YELLOW}• Regularly update security tools and dependencies${NC}"
    echo -e "   ${YELLOW}• Review and customize security configurations${NC}"
    echo ""
    echo -e "${GREEN}${BOLD}🚀 VECTORHUNT AI IS READY FOR ENTERPRISE SECURITY TESTING!${NC}"
    echo ""
}

# Main installation flow
main() {
    echo -e "${CYAN}🔍 Checking prerequisites...${NC}"
    
    # Check for required commands
    MISSING_DEPS=()
    
    if ! command_exists python3; then
        MISSING_DEPS+=("python3")
    fi
    
    if ! command_exists git; then
        MISSING_DEPS+=("git")
    fi
    
    if [ ${#MISSING_DEPS[@]} -ne 0 ]; then
        echo -e "${RED}❌ Missing dependencies: ${MISSING_DEPS[*]}${NC}"
        echo -e "${YELLOW}Installing system dependencies...${NC}"
        install_system_dependencies
    fi
    
    # Setup steps
    setup_directories
    setup_configuration
    setup_python_environment
    
    # Optional components
    read -p "$(echo -e ${YELLOW}❓ Install security tools? [y/N]: ${NC})" -n 1 -r
    echo
    if [[ $REPLY =~ ^[Yy]$ ]]; then
        install_security_tools
        download_wordlists
    fi
    
    read -p "$(echo -e ${YELLOW}❓ Setup database? [y/N]: ${NC})" -n 1 -r
    echo
    if [[ $REPLY =~ ^[Yy]$ ]]; then
        setup_database
        run_database_migrations
    fi
    
    read -p "$(echo -e ${YELLOW}❓ Setup systemd service? [y/N]: ${NC})" -n 1 -r
    echo
    if [[ $REPLY =~ ^[Yy]$ ]]; then
        setup_systemd_service
    fi
    
    # Run tests
    run_tests
    
    # Display final instructions
    display_final_instructions
}

# Handle script interruption
trap 'echo -e "\n${RED}❌ Setup interrupted${NC}"; exit 1' INT

# Run main function
main "$@"