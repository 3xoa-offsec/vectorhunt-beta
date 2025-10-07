#!/usr/bin/env python3
"""
VectorHunt AI - Quick Start Server
Simple entry point for development and testing
"""

import sys
import os
from pathlib import Path
import argparse

# Add project to path
project_root = Path(__file__).parent
sys.path.insert(0, str(project_root))

# Try to import Rich for enhanced output
try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.text import Text
    RICH_AVAILABLE = True
    console = Console()
except ImportError:
    RICH_AVAILABLE = False

def main():
    """Main entry point with enhanced visualization"""
    parser = argparse.ArgumentParser(description="VectorHunt AI Security Testing Platform")
    parser.add_argument("--host", default="0.0.0.0", help="Host to bind to")
    parser.add_argument("--port", type=int, default=8080, help="Port to bind to")
    parser.add_argument("--debug", action="store_true", help="Enable debug mode")

    args = parser.parse_args()

    # Import enhanced visualization functions from main server
    try:
        from vectorhunt_ai.server import (
            create_advanced_banner, create_initialization_progress,
            create_status_table, create_server_info_panel
        )
        enhanced_available = True
    except ImportError:
        enhanced_available = False

    if RICH_AVAILABLE and enhanced_available:
        # Use enhanced visualization from main server
        console.clear()

        # Display banner panels
        banner_panels = create_advanced_banner()
        for panel in banner_panels:
            console.print(panel)
            console.print()  # Add spacing

        # Show initialization progress
        console.print("[bold yellow]🚀 INITIALIZING VECTORHUNT AI PLATFORM...[/bold yellow]")
        console.print()

        progress, tasks = create_initialization_progress()

        with console.status("[bold green]Starting VectorHunt AI Development Server...", spinner="dots") as status:
            try:
                from vectorhunt_ai.server import VectorHuntServer

                # Create and initialize server with progress updates
                server = VectorHuntServer()

                # Simulate initialization steps
                components = list(tasks.keys())
                for i, component in enumerate(components):
                    # Update progress for current component
                    for j in range(0, 101, 25):
                        progress.update(tasks[component], completed=j)
                        import time
                        time.sleep(0.02)  # Simulate work

                    # Mark component as complete
                    progress.update(tasks[component], completed=100, description=f"[green]✅ {component} Complete")

                    # Actually initialize the component
                    if "Flask Application" in component:
                        server.initialize()
                        break  # Initialize everything at once for the Flask step

                # Show completion
                console.print("\n[bold green]🎉 ALL COMPONENTS INITIALIZED SUCCESSFULLY![/bold green]")

                # Show status table
                status_table = create_status_table()
                console.print(status_table)
                console.print()

                # Show server info
                server_panel = create_server_info_panel(args.host, args.port, args.debug)
                console.print(server_panel)

                # Final ready message
                from rich.panel import Panel
                from rich.text import Text
                ready_panel = Panel(
                    Text("🛡️  READY FOR ENTERPRISE SECURITY TESTING!\n\n", style="bold green") +
                    Text("💡 Quick Start Development Server Active", style="dim white"),
                    border_style="green",
                    padding=(1, 2)
                )
                console.print(ready_panel)
                console.print()

                # Run server
                server.run(host=args.host, port=args.port, debug=args.debug)

            except Exception as e:
                from rich.panel import Panel
                error_panel = Panel(
                    f"[bold red]❌ STARTUP FAILED[/bold red]\n\n[white]{str(e)}[/white]",
                    title="[bold red]Error Details[/bold red]",
                    border_style="red",
                    padding=(1, 1)
                )
                console.print(error_panel)
                sys.exit(1)
    else:
        # Fallback to basic Rich or ANSI colors
        if RICH_AVAILABLE:
            # Basic Rich fallback
            from rich.panel import Panel
            from rich.text import Text
            banner_text = Text()
            banner_text.append("VECTORHUNT", style="bold red")
            banner_text.append("\n\n", style="")
            banner_text.append("🚀 QUICK START DEVELOPMENT SERVER", style="bold red")

            banner_panel = Panel(banner_text, title="[bold cyan]VectorHunt AI[/bold cyan]", border_style="cyan")
            console.print(banner_panel)
            console.print("\n[bold yellow]🚀 Starting VectorHunt AI Development Server...[/bold yellow]")

            try:
                from vectorhunt_ai.server import VectorHuntServer

                # Create and initialize server
                server = VectorHuntServer()
                server.initialize()

                # Run server
                console.print("[green]✅ Server initialized successfully[/green]")
                console.print(f"[white]🌐 Web Interface: [cyan]http://localhost:{args.port}[/cyan][/white]")
                console.print(f"[white]📊 API Documentation: [cyan]http://localhost:{args.port}/api/docs[/cyan][/white]")
                console.print(f"[white]💓 Health Check: [cyan]http://localhost:{args.port}/api/health[/cyan][/white]")
                console.print(f"[white]🔄 Real-time Streaming: [cyan]ws://{args.host}:8081[/cyan][/white]")
                console.print("\n[bold green]🎯 Ready for security testing![/bold green]\n")

                server.run(host=args.host, port=args.port, debug=args.debug)

            except Exception as e:
                console.print(f"[bold red]❌ Server failed to start: {str(e)}[/bold red]")
                sys.exit(1)
        else:
            # ANSI fallback
            RED = '\033[91m'
            GREEN = '\033[92m'
            YELLOW = '\033[93m'
            BLUE = '\033[94m'
            PURPLE = '\033[95m'
            CYAN = '\033[96m'
            WHITE = '\033[97m'
            BOLD = '\033[1m'
            RESET = '\033[0m'

            banner = f"""
{RED}{BOLD}
██╗   ██╗███████╗ ██████╗████████═══════╗ ██████╗ ██████╗ ██╗  ██╗██╗   ██╗███╗   ██╗████████╗
╚██╗ ██╔╝██╔══╝  ██║        ██║   ██║   ██║██╔══██╗██╔══██║██║   ██║██║╚██╗██║   ██║
 ╚████╔╝ ███████╗╚██████╗   ██║   ╚██████╔╝██║  ██║██║  ██║╚██████╔╝██║ ╚████║   ██║
  ╚═══╝  ╚══════╝ ╚═════╝   ╚═╝    ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝   ╚═╝
{RESET}
{CYAN}╔═══════════════════════════════════════════════════════════════════════════════╗
║                    {RED}{BOLD}🚀 QUICK START DEVELOPMENT SERVER{RESET}{CYAN}                    ║
╚═══════════════════════════════════════════════════════════════════════════════╝{RESET}
"""

            print(banner)
            print(f"{YELLOW}{BOLD}🚀 Starting VectorHunt AI Development Server...{RESET}")

            try:
                from vectorhunt_ai.server import VectorHuntServer

                # Create and initialize server
                server = VectorHuntServer()
                server.initialize()

                # Run server
                print(f"{GREEN}✅ Server initialized successfully{RESET}")
                print(f"{WHITE}🌐 Web Interface: {CYAN}http://localhost:8080{RESET}")
                print(f"{WHITE}📊 API Documentation: {CYAN}http://localhost:8080/api/docs{RESET}")
                print(f"{WHITE}💓 Health Check: {CYAN}http://localhost:8080/api/health{RESET}")
                print(f"{WHITE}🔄 Real-time Streaming: {CYAN}ws://{args.host}:8081{RESET}")
                print(f"\n{GREEN}{BOLD}🎯 Ready for security testing!{RESET}\n")

                server.run(host=args.host, port=args.port, debug=args.debug)

            except Exception as e:
                print(f"{RED}{BOLD}❌ Server failed to start: {str(e)}{RESET}")
                sys.exit(1)

if __name__ == "__main__":
    main()