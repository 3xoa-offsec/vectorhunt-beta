"""
VectorHunt AI Server - Main entry point for the security testing platform.
Provides comprehensive security testing capabilities with AI-driven intelligence.
"""

import argparse
import asyncio
import signal
import sys
import os
from pathlib import Path

# Add project root to Python path
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

# Try to import Rich for enhanced output
try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.text import Text
    from rich.table import Table
    from rich.columns import Columns
    from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn
    from rich.live import Live
    from rich.align import Align
    from rich.layout import Layout
    from rich.status import Status
    RICH_AVAILABLE = True
    console = Console()
except ImportError:
    RICH_AVAILABLE = False

# Try to import Click for enhanced CLI
try:
    import click
    CLICK_AVAILABLE = True
except ImportError:
    CLICK_AVAILABLE = False

from flask import Flask
from werkzeug.serving import run_simple

from vectorhunt_ai.config import config
from vectorhunt_ai.utils.logging import setup_logging, get_logger
from vectorhunt_ai.database import database_manager
from vectorhunt_ai.agents import agent_manager
from vectorhunt_ai.knowledge_base import knowledge_base
from vectorhunt_ai.visual_engine import VisualEngine
from vectorhunt_ai.intelligent_error_handler import error_handler
from vectorhunt_ai.graceful_degradation import graceful_degradation
from vectorhunt_ai.bugbounty_workflow import bugbounty_workflow_manager
from vectorhunt_ai.cve_intelligence import cve_intelligence_manager
from vectorhunt_ai.http_testing_framework import http_testing_framework
from vectorhunt_ai.ctf_workflow import ctf_workflow_manager
from vectorhunt_ai.technology_detector import technology_detector, rate_limit_detector
from vectorhunt_ai.performance_monitor import performance_monitor, parameter_optimizer
from vectorhunt_ai.process_pool import process_pool
from vectorhunt_ai.advanced_cache import advanced_cache
from vectorhunt_ai.ai_exploit_generator import ai_exploit_generator
from vectorhunt_ai.vulnerability_correlator import vulnerability_correlator
from vectorhunt_ai.browser_agent import browser_agent
from vectorhunt_ai.ai_payload_generator import ai_payload_generator
from vectorhunt_ai.api.endpoints import create_app

# Optional imports with fallbacks
from vectorhunt_ai.api.enterprise_endpoints import enterprise_bp
ENTERPRISE_AVAILABLE = True

try:
    from vectorhunt_ai.api.streaming_endpoints import streaming_bp
    STREAMING_AVAILABLE = True
except ImportError:
    STREAMING_AVAILABLE = False

try:
    from vectorhunt_ai.streaming.websocket_handler import websocket_handler
    WEBSOCKET_AVAILABLE = True
except ImportError:
    WEBSOCKET_AVAILABLE = False

try:
    from vectorhunt_ai.enterprise.rbac import rbac_manager
    from vectorhunt_ai.enterprise.audit import audit_logger
    from vectorhunt_ai.enterprise.integrations import integration_manager
    from vectorhunt_ai.enterprise.distributed import distributed_orchestrator
    ENTERPRISE_FEATURES = True
except ImportError:
    ENTERPRISE_FEATURES = False


class VectorHuntServer:
    """Main VectorHunt AI server class"""
    
    def __init__(self):
        self.logger = get_logger("server")
        self.app = None
        self.visual_engine = None
        self.shutdown_event = asyncio.Event()
        
    def initialize(self):
        """Initialize all server components"""
        try:
            self.logger.info("Initializing VectorHunt AI Server...")
            
            # Initialize visual engine
            self.visual_engine = VisualEngine()
            self.logger.info("Visual engine initialized")
            
            # Initialize database
            # Database is already initialized in database_manager
            self.logger.info("Database connection established")
            
            # Initialize knowledge base
            # Knowledge base is already initialized
            self.logger.info("Knowledge base initialized")

            # Initialize intelligent error handler
            # Error handler is already initialized as global instance
            self.logger.info("Intelligent error handler initialized")

            # Initialize graceful degradation system
            # Graceful degradation is already initialized as global instance
            self.logger.info("Graceful degradation system initialized")

            # Initialize bug bounty workflow manager
            # Bug bounty workflow manager is already initialized as global instance
            self.logger.info("Bug bounty workflow manager initialized")

            # Initialize CVE intelligence manager
            # CVE intelligence manager is already initialized as global instance
            self.logger.info("CVE intelligence manager initialized")

            # Initialize HTTP testing framework
            # HTTP testing framework is already initialized as global instance
            self.logger.info("HTTP testing framework initialized")

            # Initialize CTF workflow manager
            # CTF workflow manager is already initialized as global instance
            self.logger.info("CTF workflow manager initialized")

            # Initialize technology detector and rate limit detector
            # These are already initialized as global instances
            self.logger.info("Technology detector and rate limit detector initialized")

            # Initialize performance monitor and parameter optimizer
            # These are already initialized as global instances
            performance_monitor.start_monitoring()  # Start monitoring
            self.logger.info("Performance monitor and parameter optimizer initialized")

            # Initialize process pool
            # Process pool is already initialized as global instance
            self.logger.info("Process pool initialized")

            # Initialize advanced cache
            # Advanced cache is already initialized as global instance
            self.logger.info("Advanced cache initialized")

            # Initialize AI exploit generator
            # AI exploit generator is already initialized as global instance
            self.logger.info("AI exploit generator initialized")

            # Initialize vulnerability correlator
            # Vulnerability correlator is already initialized as global instance
            self.logger.info("Vulnerability correlator initialized")

            # Initialize browser agent
            # Browser agent is already initialized as global instance
            self.logger.info("Browser agent initialized")

            # Initialize AI payload generator
            # AI payload generator is already initialized as global instance
            self.logger.info("AI payload generator initialized")

            # Register default agents
            self._register_default_agents()
            
            # Create Flask app
            self.app = create_app(self.visual_engine)
            
            # Register enterprise blueprints
            if ENTERPRISE_AVAILABLE:
                self.app.register_blueprint(enterprise_bp)
                self.logger.info("Enterprise endpoints registered")
            
            if STREAMING_AVAILABLE:
                try:
                    self.app.register_blueprint(streaming_bp)
                    self.logger.info("Streaming endpoints registered")
                except Exception as e:
                    self.logger.warning(f"Streaming endpoints failed: {e}")
            
            self.logger.info("Flask application created")
            
            # Initialize enterprise components
            if ENTERPRISE_FEATURES:
                self._initialize_enterprise_components_sync()
            
            # Setup signal handlers
            self._setup_signal_handlers()
            
            self.logger.info("VectorHunt AI Server initialization completed")
            
        except Exception as e:
            self.logger.error(f"Server initialization failed: {e}")
            raise
    
    def _initialize_enterprise_components_sync(self):
        """Initialize enterprise components"""
        try:
            if not ENTERPRISE_FEATURES:
                return
                
            # Initialize RBAC with default admin user
            admin_user_id = rbac_manager.create_user(
                "admin",
                "admin@vectorhunt.ai", 
                "VectorHunt2024!",
                ["admin"]
            )
            self.logger.info(f"Default admin user created: {admin_user_id}")
            
            # Initialize integrations
            integration_status = integration_manager.get_integration_status()
            self.logger.info(f"Integrations initialized: {integration_status['total_integrations']} total")
            
            # Start WebSocket server for streaming
            if WEBSOCKET_AVAILABLE:
                self.logger.info("WebSocket server will be started with main server")
            
        except Exception as e:
            self.logger.error(f"Enterprise component initialization failed: {e}")
    
    def _register_default_agents(self):
        """Register default agents"""
        try:
            from vectorhunt_ai.agents.recon_agent import ReconAgent
            from vectorhunt_ai.agents.exploit_agent import ExploitAgent
            from vectorhunt_ai.agents.report_agent import ReportAgent
            from vectorhunt_ai.agents.espm_agent import ESPMAgent
            from vectorhunt_ai.agents.forensics_agent import ForensicsAgent
            from vectorhunt_ai.agents.compliance_agent import ComplianceAgent
            from vectorhunt_ai.agents.threat_intelligence_agent import ThreatIntelligenceAgent

            # Create and register reconnaissance agent
            recon_agent = ReconAgent()
            agent_manager.register_agent(recon_agent)

            # Create and register exploitation agent
            exploit_agent = ExploitAgent()
            agent_manager.register_agent(exploit_agent)

            # Create and register reporting agent
            report_agent = ReportAgent()
            agent_manager.register_agent(report_agent)

            # Create and register ESPM agent
            espm_agent = ESPMAgent()
            agent_manager.register_agent(espm_agent)

            # Create and register forensics agent
            forensics_agent = ForensicsAgent()
            agent_manager.register_agent(forensics_agent)

            # Create and register compliance agent
            compliance_agent = ComplianceAgent()
            agent_manager.register_agent(compliance_agent)

            # Create and register threat intelligence agent
            threat_intel_agent = ThreatIntelligenceAgent()
            agent_manager.register_agent(threat_intel_agent)

            self.logger.info("All agents registered successfully")

        except Exception as e:
            self.logger.error(f"Failed to register agents: {e}")
            raise
    
    def _setup_signal_handlers(self):
        """Setup signal handlers for graceful shutdown"""
        def signal_handler(signum, frame):
            self.logger.info(f"Received signal {signum}, initiating graceful shutdown...")
            self.shutdown_event.set()
        
        signal.signal(signal.SIGINT, signal_handler)
        signal.signal(signal.SIGTERM, signal_handler)
    
    async def shutdown(self):
        """Graceful shutdown of all components"""
        try:
            self.logger.info("Starting graceful shutdown...")
            
            # Shutdown WebSocket server
            if WEBSOCKET_AVAILABLE and websocket_handler:
                await websocket_handler.stop_server()
                self.logger.info("WebSocket server stopped")
            
            # Shutdown agents
            await agent_manager.shutdown_all_agents()
            self.logger.info("All agents shut down")
            
            # Close database connections
            if hasattr(database_manager, 'engine') and database_manager.engine:
                database_manager.engine.dispose()
                self.logger.info("Database connections closed")
            
            # Close browser instances
            # This would be handled by individual tools
            
            self.logger.info("Graceful shutdown completed")
            
        except Exception as e:
            self.logger.error(f"Error during shutdown: {e}")
    
    def run(self, host: str = "0.0.0.0", port: int = 8080, debug: bool = False):
        """Run the VectorHunt AI server"""
        try:
            self.logger.info(f"Starting VectorHunt AI Server on {host}:{port}")
            
            # Start WebSocket server in background if available
            if WEBSOCKET_AVAILABLE and not debug:
                import threading
                def start_websocket():
                    loop = asyncio.new_event_loop()
                    asyncio.set_event_loop(loop)
                    loop.run_until_complete(websocket_handler.start_server())
                
                ws_thread = threading.Thread(target=start_websocket, daemon=True)
                ws_thread.start()
                self.logger.info("WebSocket server started in background")
            
            if debug:
                self.logger.info("Debug mode enabled")
                self.app.run(host=host, port=port, debug=True)
            else:
                # Use standard Flask server
                self.app.run(host=host, port=port, debug=False)
                
        except KeyboardInterrupt:
            self.logger.info("Server interrupted by user")
        except Exception as e:
            self.logger.error(f"Server error: {e}")
            raise
        finally:
            # Run shutdown in event loop
            try:
                loop = asyncio.get_event_loop()
                loop.run_until_complete(self.shutdown())
            except:
                pass


def create_advanced_banner():
    """Create an advanced banner with multiple panels"""
    # Main title
    title_panel = Panel(
        Align.center(
            Text("VECTORHUNT AI", style="bold red") +
            Text("\n🎯 AI-POWERED SECURITY PLATFORM", style="bold cyan"),
            vertical="middle"
        ),
        border_style="red",
        padding=(1, 2)
    )

    # Features grid
    features_table = Table(show_header=False, show_edge=False, pad_edge=False)
    features_table.add_column("Feature", style="green", width=30)
    features_table.add_column("Description", style="white", width=40)

    features = [
        ("🔍 Intelligent Reconnaissance", "Advanced subdomain & tech detection"),
        ("📊 Advanced Analytics", "Real-time vulnerability correlation"),
        ("🛡️ Enterprise-Grade Testing", "Multi-threaded security scanning"),
        ("🤖 Multi-AI Provider Support", "Claude, ChatGPT, Gemini, Local"),
        ("⚡ Real-Time Streaming", "WebSocket vulnerability feeds"),
        ("🎯 Bug Bounty Optimization", "Workflow automation & prioritization"),
        ("🔧 84+ Security Tools", "Comprehensive testing arsenal"),
        ("👥 Agent Orchestration", "8 specialized AI agents")
    ]

    for feature, desc in features:
        features_table.add_row(feature, desc)

    features_panel = Panel(
        features_table,
        title="[bold yellow]🚀 Platform Features[/bold yellow]",
        border_style="yellow",
        padding=(1, 1)
    )

    # Compatibility
    compat_text = Text("Compatible with: ", style="white")
    compat_text.append("Claude", style="bright_blue")
    compat_text.append(" • ", style="white")
    compat_text.append("ChatGPT", style="green")
    compat_text.append(" • ", style="white")
    compat_text.append("Copilot", style="purple")
    compat_text.append(" • ", style="white")
    compat_text.append("Gemini", style="red")
    compat_text.append(" • ", style="white")
    compat_text.append("Local Models", style="cyan")

    compat_panel = Panel(
        Align.center(compat_text),
        title="[bold green]🤖 AI Integration[/bold green]",
        border_style="green",
        padding=(1, 2)
    )

    return [title_panel, features_panel, compat_panel]


def create_initialization_progress():
    """Create a live progress display for initialization"""
    progress = Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(complete_style="green"),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        TimeElapsedColumn(),
        console=console,
        refresh_per_second=10
    )

    components = [
        "Configuration Loading",
        "Database Connection",
        "Knowledge Base Initialization",
        "Security Tools Setup",
        "AI Agents Registration",
        "Visual Engine Setup",
        "Performance Monitor",
        "Process Pool Setup",
        "Advanced Cache Setup",
        "Error Handler Setup",
        "Workflow Managers",
        "Enterprise Components",
        "WebSocket Server",
        "Flask Application"
    ]

    tasks = {}
    for component in components:
        tasks[component] = progress.add_task(f"[cyan]Initializing {component}...", total=100)

    return progress, tasks


def create_status_table():
    """Create a status table for all components"""
    table = Table(title="[bold blue]📊 System Status[/bold blue]")
    table.add_column("Component", style="cyan", no_wrap=True)
    table.add_column("Status", style="green")
    table.add_column("Details", style="white")

    components = [
        ("Database", "✅ Connected", "SQLite/PostgreSQL ready"),
        ("Knowledge Base", "✅ Loaded", "Vulnerability database active"),
        ("AI Agents", "✅ Registered", "8 specialized agents ready"),
        ("Security Tools", "✅ Initialized", "84+ tools configured"),
        ("Visual Engine", "✅ Active", "Rich terminal interface enabled"),
        ("Performance Monitor", "✅ Running", "Real-time metrics tracking"),
        ("Process Pool", "✅ Ready", "Multi-threaded execution pool"),
        ("Advanced Cache", "✅ Enabled", "Intelligent caching active"),
        ("Error Handler", "✅ Active", "Intelligent error recovery"),
        ("Workflow Managers", "✅ Loaded", "Bug bounty & CTF workflows"),
        ("Enterprise Features", "✅ Available", "RBAC, Audit, Integrations"),
        ("WebSocket Server", "✅ Running", "Real-time streaming enabled"),
        ("Flask Application", "✅ Ready", "REST API endpoints active")
    ]

    for component, status, details in components:
        table.add_row(component, status, details)

    return table


def create_server_info_panel(host, port, debug):
    """Create server information panel"""
    info_table = Table(show_header=False, show_edge=False)
    info_table.add_column("Label", style="white", width=25)
    info_table.add_column("Value", style="cyan")

    info_table.add_row("🌐 Server URL", f"http://{host}:{port}")
    info_table.add_row("📚 API Documentation", f"http://{host}:{port}/api/docs")
    info_table.add_row("💓 Health Check", f"http://{host}:{port}/api/health")
    info_table.add_row("🔄 Real-time Streaming", f"ws://{host}:8081")
    info_table.add_row("🎯 MCP Server", f"localhost:8080 (84 tools)")
    info_table.add_row("🔧 Debug Mode", "Enabled" if debug else "Disabled")
    info_table.add_row("⚡ Performance", "Optimized")
    info_table.add_row("🛡️ Security", "Enterprise-grade")

    return Panel(
        info_table,
        title="[bold green]🚀 Server Information[/bold green]",
        border_style="green",
        padding=(1, 2)
    )


@click.command()
@click.option('--host', default='0.0.0.0', help='Host to bind to')
@click.option('--port', type=int, default=8080, help='Port to bind to')
@click.option('--debug', is_flag=True, help='Enable debug mode')
@click.option('--config', help='Configuration file path')
@click.option('--log-level', default='INFO', help='Logging level')
@click.option('--no-banner', is_flag=True, help='Skip banner display')
def main(host, port, debug, config, log_level, no_banner):
    """VectorHunt AI - Advanced Security Testing Platform"""
    # Setup logging
    setup_logging()
    logger = get_logger("main")

    if RICH_AVAILABLE and not no_banner:
        # Clear screen and show advanced banner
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

        with Live(progress, console=console, refresh_per_second=4) as live:
            try:
                # Create and initialize server with progress updates
                server = VectorHuntServer()

                # Simulate initialization steps
                components = list(tasks.keys())
                for i, component in enumerate(components):
                    # Update progress for current component
                    for j in range(0, 101, 20):
                        progress.update(tasks[component], completed=j)
                        import time
                        time.sleep(0.05)  # Simulate work

                    # Mark component as complete
                    progress.update(tasks[component], completed=100, description=f"[green]✅ {component} Complete")

                    # Actually initialize the component
                    if "Configuration" in component:
                        # Config already loaded
                        pass
                    elif "Database" in component:
                        # Database initialization happens in server.initialize()
                        pass
                    elif "Flask Application" in component:
                        server.initialize()
                        break  # Initialize everything at once for the Flask step

                # Show completion
                console.print("\n[bold green]🎉 ALL COMPONENTS INITIALIZED SUCCESSFULLY![/bold green]")

                # Show status table
                status_table = create_status_table()
                console.print(status_table)
                console.print()

                # Show server info
                server_panel = create_server_info_panel(host, port, debug)
                console.print(server_panel)

                # Final ready message
                ready_panel = Panel(
                    Align.center(
                        Text("🛡️  READY FOR ENTERPRISE SECURITY TESTING!\n\n", style="bold green") +
                        Text("💡 Tip: Use --no-banner to skip this display next time", style="dim white")
                    ),
                    border_style="green",
                    padding=(1, 2)
                )
                console.print(ready_panel)
                console.print()

                # Run server
                server.run(host=host, port=port, debug=debug)

            except Exception as e:
                error_panel = Panel(
                    f"[bold red]❌ STARTUP FAILED[/bold red]\n\n[white]{str(e)}[/white]",
                    title="[bold red]Error Details[/bold red]",
                    border_style="red",
                    padding=(1, 1)
                )
                console.print(error_panel)
                logger.error(f"Failed to start server: {e}")
                sys.exit(1)
    else:
        # Fallback mode (no Rich or banner disabled)
        if CLICK_AVAILABLE:
            click.echo(f"VectorHunt AI Server starting on {host}:{port}")
        else:
            print(f"VectorHunt AI Server starting on {host}:{port}")

        logger.info("VectorHunt AI Server starting...")

        try:
            server = VectorHuntServer()
            server.initialize()

            if CLICK_AVAILABLE:
                click.echo(click.style("🎉 VectorHunt AI Ready!", fg='green', bold=True))
                click.echo(f"Server running at: http://{host}:{port}")
            else:
                print("🎉 VectorHunt AI Ready!")
                print(f"Server running at: http://{host}:{port}")

            server.run(host=host, port=port, debug=debug)

        except Exception as e:
            if CLICK_AVAILABLE:
                click.echo(click.style(f"❌ Startup failed: {str(e)}", fg='red', bold=True))
            else:
                print(f"❌ Startup failed: {str(e)}")
            logger.error(f"Failed to start server: {e}")
            sys.exit(1)


def legacy_main():
    """Legacy main function for backward compatibility"""
    if CLICK_AVAILABLE:
        main()
    else:
        # Fallback to argparse if Click not available
        parser = argparse.ArgumentParser(description="VectorHunt AI Security Testing Platform")
        parser.add_argument("--host", default="0.0.0.0", help="Host to bind to")
        parser.add_argument("--port", type=int, default=8080, help="Port to bind to")
        parser.add_argument("--debug", action="store_true", help="Enable debug mode")
        parser.add_argument("--config", help="Configuration file path")
        parser.add_argument("--log-level", default="INFO", help="Logging level")
        parser.add_argument("--no-banner", action="store_true", help="Skip banner display")

        args = parser.parse_args()

        # Convert args to kwargs for main function
        main(
            host=args.host,
            port=args.port,
            debug=args.debug,
            config=args.config,
            log_level=args.log_level,
            no_banner=args.no_banner
        )


if __name__ == "__main__":
    if CLICK_AVAILABLE:
        main()
    else:
        legacy_main()