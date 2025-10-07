#!/usr/bin/env python3
"""
VectorHunt AI - Smart Installer
Installs dependencies with fallback for compatibility issues
"""

import subprocess
import sys
import os
from pathlib import Path

# Try to import Rich for enhanced output
try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.text import Text
    RICH_AVAILABLE = True
    console = Console()
except ImportError:
    RICH_AVAILABLE = False

def run_command(cmd, description=""):
    """Run command with error handling"""
    if RICH_AVAILABLE:
        console.print(f"[blue]🔧 {description}[/blue]")
        try:
            result = subprocess.run(cmd, shell=True, check=True, capture_output=True, text=True)
            console.print(f"[green]✅ {description} - Success[/green]")
            return True
        except subprocess.CalledProcessError as e:
            console.print(f"[red]❌ {description} - Failed: {e.stderr}[/red]")
            return False
    else:
        print(f"🔧 {description}")
        try:
            result = subprocess.run(cmd, shell=True, check=True, capture_output=True, text=True)
            print(f"✅ {description} - Success")
            return True
        except subprocess.CalledProcessError as e:
            print(f"❌ {description} - Failed: {e.stderr}")
            return False

def install_core_dependencies():
    """Install core dependencies"""
    if RICH_AVAILABLE:
        console.print("[bold blue]📦 Installing core dependencies...[/bold blue]")
    else:
        print("📦 Installing core dependencies...")

    # Upgrade pip first
    run_command(f"{sys.executable} -m pip install --upgrade pip", "Upgrading pip")

    # Install core requirements
    success = run_command(f"{sys.executable} -m pip install -r requirements.txt", "Installing core dependencies")

    if not success:
        if RICH_AVAILABLE:
            console.print("[yellow]⚠️  Some core dependencies failed. Trying individual installation...[/yellow]")
        else:
            print("⚠️  Some core dependencies failed. Trying individual installation...")

        # Essential packages that should always work
        essential_packages = [
            "Flask==2.3.3",
            "requests==2.31.0",
            "python-dotenv==1.0.0",
            "click==8.1.7",
            "colorama==0.4.6",
            "PyYAML==6.0.1",
            "beautifulsoup4==4.12.2",
            "cryptography==41.0.7",
            "aiohttp==3.8.6"
        ]

        for package in essential_packages:
            run_command(f"{sys.executable} -m pip install {package}", f"Installing {package}")

def install_optional_dependencies():
    """Install optional dependencies with fallbacks"""
    if RICH_AVAILABLE:
        console.print("[bold blue]🔧 Installing optional dependencies...[/bold blue]")
    else:
        print("🔧 Installing optional dependencies...")

    # Try to install optional requirements
    success = run_command(f"{sys.executable} -m pip install -r requirements-optional.txt", "Installing optional dependencies")

    if not success:
        if RICH_AVAILABLE:
            console.print("[yellow]⚠️  Some optional dependencies failed. This is normal.[/yellow]")
            console.print("[cyan]💡 VectorHunt AI will work with reduced functionality.[/cyan]")
        else:
            print("⚠️  Some optional dependencies failed. This is normal.")
            print("💡 VectorHunt AI will work with reduced functionality.")

        # Try individual optional packages
        optional_packages = [
            ("websockets==12.0", "Real-time streaming"),
            ("redis==5.0.1", "Caching and queues"),
            ("selenium==4.15.2", "Browser automation"),
            ("psutil==5.9.6", "System monitoring")
        ]

        for package, description in optional_packages:
            run_command(f"{sys.executable} -m pip install {package}", f"Installing {description}")

def create_config_files():
    """Create default configuration files"""
    if RICH_AVAILABLE:
        console.print("[bold blue]⚙️  Creating configuration files...[/bold blue]")
    else:
        print("⚙️  Creating configuration files...")

    # Create .env file
    env_content = """# VectorHunt AI Configuration
VECTORHUNT_ENV=development
VECTORHUNT_DEBUG=true
VECTORHUNT_HOST=0.0.0.0
VECTORHUNT_PORT=8080

# AI Configuration (Add your API keys)
# OPENAI_API_KEY=your_openai_api_key_here
# ANTHROPIC_API_KEY=your_anthropic_api_key_here

# Database Configuration (SQLite for development)
DB_TYPE=sqlite
DB_PATH=vectorhunt.db

# Security Configuration
SECRET_KEY=vectorhunt_dev_secret_key_change_in_production
ENCRYPTION_KEY=dev_encryption_key_change_in_production

# Logging Configuration
LOG_LEVEL=INFO
LOG_FILE=vectorhunt.log
"""

    with open('.env', 'w') as f:
        f.write(env_content)

    if RICH_AVAILABLE:
        console.print("[green]✅ Configuration files created[/green]")
    else:
        print("✅ Configuration files created")

def main():
    """Main installer"""
    print("""
🚀 VectorHunt AI Smart Installer
================================
""")
    
    # Check Python version
    if sys.version_info < (3, 8):
        if RICH_AVAILABLE:
            console.print("[bold red]❌ Python 3.8+ required[/bold red]")
        else:
            print("❌ Python 3.8+ required")
        sys.exit(1)
    
    if RICH_AVAILABLE:
        console.print(f"[green]✅ Python {sys.version_info.major}.{sys.version_info.minor} detected[/green]")
    else:
        print(f"✅ Python {sys.version_info.major}.{sys.version_info.minor} detected")
    
    # Install dependencies
    install_core_dependencies()
    install_optional_dependencies()
    
    # Create config files
    create_config_files()
    
    # Create directories
    directories = ["logs", "reports", "data", "tmp"]
    for directory in directories:
        Path(directory).mkdir(exist_ok=True)
    
    if RICH_AVAILABLE:
        completion_text = Text()
        completion_text.append("🎉 Installation Complete!\n\n", style="bold green")
        completion_text.append("🚀 Quick Start:\n", style="bold blue")
        completion_text.append("   python start_server.py\n\n", style="white")
        completion_text.append("🤖 MCP for AI platforms:\n", style="bold blue")
        completion_text.append("   python start_mcp.py\n\n", style="white")
        completion_text.append("📚 Documentation:\n", style="bold blue")
        completion_text.append("   Check README.md for detailed usage\n\n", style="white")
        completion_text.append("⚠️  Note: Some optional features may be disabled if dependencies failed.\n", style="yellow")
        completion_text.append("   This is normal and VectorHunt AI will work with core functionality.", style="yellow")

        completion_panel = Panel(completion_text, border_style="green")
        console.print(completion_panel)
    else:
        print("""
🎉 Installation Complete!

🚀 Quick Start:
   python start_server.py

🤖 MCP for AI platforms:
   python start_mcp.py

📚 Documentation:
   Check README.md for detailed usage

⚠️  Note: Some optional features may be disabled if dependencies failed.
   This is normal and VectorHunt AI will work with core functionality.
""")

if __name__ == "__main__":
    main()